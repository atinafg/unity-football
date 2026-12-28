const crypto = require("crypto");
const { BOT_TOKEN, SUPABASE_URL, SUPABASE_SECRET_KEY, ADMIN_ID } = process.env;

function telegramUser(initData) {
  const p = new URLSearchParams(initData);
  const hash = p.get("hash") || "";
  p.delete("hash");
  const text = [...p].map(([k, v]) => k + "=" + v).sort().join("\n");
  const key = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const good = crypto.createHmac("sha256", key).update(text).digest("hex");
  const fresh = Date.now() / 1000 - Number(p.get("auth_date")) < 86400;
  return good === hash && fresh ? JSON.parse(p.get("user")) : null;
}

async function db(path, method = "GET", body, prefer) {
  const r = await fetch(SUPABASE_URL + "/rest/v1/" + path, {
    method,
    headers: { apikey: SUPABASE_SECRET_KEY, "Content-Type": "application/json", ...(prefer && { Prefer: prefer }) },
    body: body && JSON.stringify(body)
  });
  const t = await r.text();
  if (!r.ok) throw new Error(t);
  return t ? JSON.parse(t) : null;
}

const hashPw = (pw, salt = crypto.randomBytes(16).toString("hex")) =>
  salt + ":" + crypto.scryptSync(pw, salt, 32).toString("hex");

module.exports = async (req, res) => {
  try {
    const b = req.body || {};
    const user = telegramUser(b.initData || "");
    if (!user) return res.status(401).json({ error: "Open the app from the Telegram bot." });
    const me = user.id, admin = String(me) === String(ADMIN_ID), a = b.action;
    const match = Number(b.match) || 0;
    const mine = `signups?match_id=eq.${match}&player_id=eq.${me}`;

    const [acct] = await db(`players?telegram_id=eq.${me}&select=password_hash`);
    const saved = acct && acct.password_hash, pw = String(b.password || "");
    if (!admin && saved && hashPw(pw, saved.split(":")[0]) !== saved) {
      if (a === "load" && !pw) return res.json({ locked: true });
      return res.status(401).json({ error: "Wrong password." });
    }
    if (!admin && !saved && !["load", "profile"].includes(a)) throw new Error("Create your profile first.");

    if (["create", "format", "cancel", "mark", "reject"].includes(a) && !admin)
      return res.status(403).json({ error: "Admin only." });

    if (a === "profile") {
      if (!admin && !saved && pw.length < 4) throw new Error("Use a password of at least 4 characters.");
      await db("players", "POST", { telegram_id: me, name: String(b.name || user.first_name).slice(0, 50),
        department: String(b.dept || "").slice(0, 60), position: String(b.pos || ""), skill: Number(b.skill), ...(!admin && !saved && { password_hash: hashPw(pw) }) },
        "resolution=merge-duplicates");
      if (!admin) await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: ADMIN_ID, text: ["Player profile saved",
          "Name: " + (b.name || user.first_name), "Username: " + (user.username ? "@" + user.username : "none"),
          "Department: " + (b.dept || "-"), "Position: " + b.pos, "Skill: " + b.skill, "Telegram ID: " + me].join("\n") })
      }).catch(() => {});
    }

    if (a === "pick") {
      const [m] = await db(`matches?id=eq.${match}&select=format,status,signups(player_id)`);
      if (!m || m.status !== "Open") throw new Error("This match is closed.");
      if (m.format && m.format !== b.pref) throw new Error("The format is already confirmed.");
      const joined = m.signups.some(s => s.player_id === me);
      if (!joined && m.signups.length >= (m.format || 15)) throw new Error("This match is full.");
      if (joined) await db(mine, "PATCH", { preference: b.pref });
      else await db("signups", "POST", { match_id: match, player_id: me, preference: b.pref });
    }
    if (a === "leave") {
      const [s] = await db(mine + "&select=paid,receipt_sent");
      if (s && (s.paid || s.receipt_sent)) throw new Error("You already paid. Contact the admin.");
      await db(mine, "DELETE");
    }
    if (a === "upload") {
      const img = String(b.image || "");
      if (!/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(img) || img.length > 900000) throw new Error("Choose a smaller screenshot.");
      const [s] = await db(mine + "&select=paid,matches(format,status)");
      if (!s || s.paid || !s.matches.format || s.matches.status !== "Open") throw new Error("You can't send a payment for this match now.");
      await db(mine, "PATCH", { receipt: img, receipt_sent: true });
    }
    if (a === "receipt") {
      const who = admin ? Number(b.player) : me;
      const [s] = await db(`signups?match_id=eq.${match}&player_id=eq.${who}&select=receipt`);
      return res.json({ image: s && s.receipt });
    }
    if (a === "reject")
      await db(`signups?match_id=eq.${match}&player_id=eq.${Number(b.player)}`, "PATCH", { receipt: null, receipt_sent: false, paid: false });
    if (a === "create") await db("matches", "POST", { match_date: b.date, time_slot: b.slot, pitch: b.pitch });
    if (a === "cancel") await db(`matches?id=eq.${match}`, "PATCH", { status: "Cancelled" });
    if (a === "format") {
      const joined = await db(`signups?match_id=eq.${match}&select=player_id`);
      if (joined.length > b.format) throw new Error("Too many players have joined.");
      await db(`matches?id=eq.${match}`, "PATCH", { format: b.format });
    }
    if (a === "mark" && ["paid", "attended"].includes(b.field))
      await db(`signups?match_id=eq.${match}&player_id=eq.${Number(b.player)}`, "PATCH", { [b.field]: !!b.value });
    if (a === "chat")
      await db("messages", "POST", { match_id: match, player_id: me, body: String(b.text).slice(0, 500) });

    const [profile] = await db(`players?telegram_id=eq.${me}`);
    const rows = await db("matches?select=*,signups(player_id,preference,paid,attended,receipt_sent,players(name,skill)),messages(player_id,body,created_at,players(name))&order=match_date&messages.order=created_at");
    res.json({
      id: me, admin,
      me: profile ? { name: profile.name, dept: profile.department, pos: profile.position, skill: profile.skill, done: admin || !!profile.password_hash }
                  : { name: user.first_name, dept: "", pos: "Midfielder", skill: 3, done: false },
      matches: rows.map(m => ({
        id: m.id, date: m.match_date, slot: m.time_slot, pitch: m.pitch, format: m.format || 0, status: m.status,
        players: m.signups.map(s => ({ id: s.player_id, n: s.players.name, s: s.players.skill, pref: s.preference,
          paid: s.paid, sent: s.receipt_sent, here: s.attended, me: s.player_id === me })),
        chat: m.messages.filter(x => admin || x.player_id === me).map(x => x.players.name + ": " + x.body)
      }))
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
};
