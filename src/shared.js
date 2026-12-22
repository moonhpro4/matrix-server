// Matrix Shared: a host makes private accounts for many people (100+) under one space.
// Each member gets a link / QR code that logs them straight in, and if they lose access
// they can ask the host by email for a new password.
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");
const { sendEmail } = require("./email");
const { purgeAccount, parseIdentity } = require("./accounts");

const WEB_URL = process.env.WEB_URL || "https://moonhpro4.github.io/matrix-messenger/web/";
const MAX_MEMBERS = Number(process.env.SHARED_MAX_MEMBERS || 1000);
const JOIN_DAYS = 30;
const NAME_RE = /^[a-z0-9._-]{1,30}$/;

const sharedKey = (hostPrefix) => "shared:" + hostPrefix;
const joinKey = (t) => "server:sharedjoin:" + t;

// PBKDF2-SHA256, 100000 rounds, 16-byte salt, 32-byte hash: same as the apps.
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(Buffer.from(String(pw), "utf8"), salt, 100000, 32, "sha256");
  return `100000.${salt.toString("base64")}.${hash.toString("base64")}`;
}
function passwordMatches(pw, stored) {
  const [iter, salt, hash] = String(stored || "").split(".");
  if (!iter || !salt || !hash) return false;
  try {
    const want = Buffer.from(hash, "base64");
    const got = crypto.pbkdf2Sync(Buffer.from(String(pw), "utf8"), Buffer.from(salt, "base64"), Number(iter), want.length, "sha256");
    return crypto.timingSafeEqual(got, want);
  } catch { return false; }
}
const esc = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
const userJson = (r) => `{"username":"${esc(r.username)}","subdomain":"${esc(r.subdomain)}","passwordHash":"${esc(r.passwordHash)}",` +
  `"email":${r.email ? `"${esc(r.email)}"` : "null"},"verified":${r.verified === true || r.verified === "true"},"createdAt":${Number(r.createdAt) || 0}}`;

async function serverSecret(pool) {
  let s = await kvdb.get(pool, "server:secret");
  if (!s) {
    s = crypto.randomBytes(32).toString("hex");
    await pool.query("INSERT INTO kv_store (key, value) VALUES ('server:secret', $1) ON CONFLICT (key) DO NOTHING", [s]);
    s = await kvdb.get(pool, "server:secret");
  }
  return s;
}

function createSharedRouter(pool, sessions) {
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));

  const getUser = async (prefix) => { const j = await kvdb.get(pool, "user:" + prefix); if (!j) return null; try { return JSON.parse(j); } catch { return null; } };
  const getSpace = async (prefix) => { const j = await kvdb.get(pool, sharedKey(prefix)); if (!j) return null; try { return JSON.parse(j); } catch { return null; } };
  const saveSpace = (prefix, sp) => kvdb.put(pool, sharedKey(prefix), JSON.stringify(sp));

  const sign = async (data) => crypto.createHmac("sha256", await serverSecret(pool)).update(data).digest("base64url");
  async function makeToken(identity) {
    const exp = Date.now() + 30 * 86400e3;
    const body = Buffer.from(JSON.stringify({ h: identity, exp })).toString("base64url");
    return body + "." + (await sign(body));
  }
  async function readToken(tok) {
    const [body, sig] = String(tok || "").split(".");
    if (!body || !sig) return null;
    const want = Buffer.from(await sign(body)), got = Buffer.from(sig);
    if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
    try { const o = JSON.parse(Buffer.from(body, "base64url").toString()); return o.exp > Date.now() ? o.h : null; } catch { return null; }
  }

  // Slow down password guessing.
  const tries = new Map();
  const tooMany = (k, n = 10) => {
    const now = Date.now(), r = (tries.get(k) || []).filter((t) => now - t < 15 * 60e3);
    tries.set(k, r);
    if (r.length >= n) return true;
    r.push(now);
    return false;
  };

  // The host proves who they are once, and gets a token for the Matrix Shared screen.
  router.post("/login", async (req, res) => {
    if (tooMany("login:" + (req.ip || "?"))) return res.status(429).json({ error: "Too many tries. Wait 15 minutes." });
    const who = parseIdentity(req.body && req.body.host);
    if (!who) return res.status(400).json({ error: "Invalid account." });
    const user = await getUser(who.prefix);
    if (!user || !passwordMatches((req.body && req.body.password) || "", user.passwordHash)) return res.status(401).json({ error: "Incorrect password." });
    if (who.user.includes("+")) return res.status(400).json({ error: "Matrix Shared members can't host their own Matrix Shared." });
    const space = await getSpace(who.prefix);
    res.json({ token: await makeToken(who.identity), enabled: !!space, email: user.email || null });
  });

  async function host(req, res) {
    const identity = await readToken(String(req.headers.authorization || "").replace(/^Bearer\s+/i, ""));
    if (!identity) { res.status(401).json({ error: "Please enter your password again." }); return null; }
    return parseIdentity(identity);
  }

  // Turn Matrix Shared on (a host email is required, for lost-password requests).
  router.post("/enable", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    try {
      const user = await getUser(h.prefix);
      let email = user.email;
      const given = String((req.body && req.body.email) || "").trim().toLowerCase();
      if (given) {
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(given)) return res.status(400).json({ error: "That email doesn't look right." });
        if (user.email) await pool.query("DELETE FROM kv_store WHERE key = $1", ["emaillookup:" + String(user.email).toLowerCase()]);
        user.email = given;
        await kvdb.put(pool, "user:" + h.prefix, userJson(user));
        await kvdb.put(pool, "emaillookup:" + given, h.identity);
        email = given;
      }
      if (!email) return res.status(400).json({ error: "Matrix Shared needs an email for you, so members can ask you for a new password." });
      const space = (await getSpace(h.prefix)) || { host: h.identity, createdAt: Date.now(), members: [], requests: [] };
      await saveSpace(h.prefix, space);
      res.json({ ok: true, email });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  const memberIdentity = (h, name) => `${name}+${h.user}@${h.sub}`;
  async function joinLink(identity) {
    const t = crypto.randomBytes(18).toString("base64url");
    await kvdb.put(pool, joinKey(t), JSON.stringify({ identity, exp: Date.now() + JOIN_DAYS * 86400e3 }));
    return WEB_URL + "#join=" + t;
  }

  router.get("/members", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    const space = await getSpace(h.prefix);
    if (!space) return res.status(404).json({ error: "Matrix Shared isn't on yet." });
    res.json({ host: h.identity, members: space.members, requests: space.requests || [] });
  });

  router.post("/members", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    try {
      const space = await getSpace(h.prefix);
      if (!space) return res.status(404).json({ error: "Matrix Shared isn't on yet." });
      const name = String((req.body && req.body.name) || "").trim().toLowerCase();
      const pw = String((req.body && req.body.password) || "");
      if (!NAME_RE.test(name)) return res.status(400).json({ error: "Names can use letters, numbers, dots, dashes and underscores (up to 30)." });
      if (pw.length < 6) return res.status(400).json({ error: "The password needs at least 6 characters." });
      if (space.members.length >= MAX_MEMBERS) return res.status(400).json({ error: `Matrix Shared holds up to ${MAX_MEMBERS} people.` });
      const identity = memberIdentity(h, name);
      const m = parseIdentity(identity);
      if (space.members.some((x) => x.name === name) || (await getUser(m.prefix))) return res.status(409).json({ error: "Someone already has that name here." });
      await kvdb.put(pool, "user:" + m.prefix, userJson({ username: m.user, subdomain: m.sub, passwordHash: hashPassword(pw), email: null, verified: false, createdAt: Math.floor(Date.now() / 1000) }));
      space.members.push({ name, identity, createdAt: Date.now() });
      await saveSpace(h.prefix, space);
      res.json({ ok: true, name, identity, link: await joinLink(identity) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  router.post("/members/:name/link", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    const space = await getSpace(h.prefix);
    const m = space && space.members.find((x) => x.name === String(req.params.name).toLowerCase());
    if (!m) return res.status(404).json({ error: "No such member." });
    res.json({ link: await joinLink(m.identity), identity: m.identity });
  });

  router.delete("/members/:name", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    try {
      const space = await getSpace(h.prefix);
      const m = space && space.members.find((x) => x.name === String(req.params.name).toLowerCase());
      if (!m) return res.status(404).json({ error: "No such member." });
      await purgeAccount(pool, parseIdentity(m.identity), async () => {});
      space.members = space.members.filter((x) => x !== m);
      space.requests = (space.requests || []).filter((r) => r.name !== m.name);
      await saveSpace(h.prefix, space);
      res.json({ ok: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // The host gives a member a new password; it's emailed to them if they asked by email.
  router.post("/reset", async (req, res) => {
    const h = await host(req, res); if (!h) return;
    try {
      const space = await getSpace(h.prefix);
      const name = String((req.body && req.body.name) || "").toLowerCase();
      const pw = String((req.body && req.body.password) || "");
      const m = space && space.members.find((x) => x.name === name);
      if (!m) return res.status(404).json({ error: "No such member." });
      if (pw.length < 6) return res.status(400).json({ error: "The password needs at least 6 characters." });
      const mp = parseIdentity(m.identity);
      const user = await getUser(mp.prefix);
      if (!user) return res.status(404).json({ error: "That member's account is gone." });
      user.passwordHash = hashPassword(pw);
      await kvdb.put(pool, "user:" + mp.prefix, userJson(user));
      const request = (space.requests || []).find((r) => r.name === name);
      const link = await joinLink(m.identity);
      let emailed = null;
      if (request) {
        try {
          await sendEmail(request.email, "Your new Matrix Shared login",
            `Hi ${name},\n\n${h.identity} gave you a new password for Matrix Shared.\n\n` +
            `Log in with:\n  Host: ${h.identity}\n  Your name: ${name}\n  New password: ${pw}\n\n` +
            `Or open this link to log straight in:\n${link}\n\nYour account is ${m.identity}.\n`);
          emailed = request.email;
        } catch (e) { return res.status(502).json({ error: "The password changed, but the email couldn't be sent: " + e.message }); }
        space.requests = space.requests.filter((r) => r !== request);
        await saveSpace(h.prefix, space);
      }
      res.json({ ok: true, emailed, link });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // Member lost access: check they really are a member, then email the host.
  router.post("/recover", async (req, res) => {
    if (tooMany("recover:" + (req.ip || "?"), 5)) return res.status(429).json({ error: "Too many requests. Try again later." });
    try {
      let hostId = String((req.body && req.body.host) || "").trim().toLowerCase();
      // Just a private subdomain: its owner is the host.
      if (hostId && !hostId.includes("@")) {
        const sub = JSON.parse((await kvdb.get(pool, "subdomain:" + hostId)) || "null");
        if (!sub || !sub.createdBy) return res.status(404).json({ error: "There's no host on " + hostId + "." });
        hostId = String(sub.createdBy).toLowerCase();
      }
      const h = parseIdentity(hostId);
      const name = String((req.body && req.body.name) || "").trim().toLowerCase();
      const email = String((req.body && req.body.email) || "").trim().toLowerCase();
      if (!h) return res.status(400).json({ error: "Type the host as name@subdomain (or just their private subdomain)." });
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: "Type your email so the host can send you a new password." });
      const space = await getSpace(h.prefix);
      const member = space && space.members.find((x) => x.name === name);
      if (!member) return res.status(404).json({ error: "You're not a person registered on this Matrix Shared." });
      const hostUser = await getUser(h.prefix);
      if (!hostUser || !hostUser.email) return res.status(400).json({ error: "The host hasn't set an email, so they can't be reached." });
      space.requests = (space.requests || []).filter((r) => r.name !== name);
      space.requests.push({ name, email, at: Date.now() });
      await saveSpace(h.prefix, space);
      await sendEmail(hostUser.email, `${name} lost their Matrix Shared login`,
        `Hi,\n\n"${name}" (${member.identity}) can't get into their Matrix Shared account and asked for a new password.\n\n` +
        `Open Matrix Messenger → Settings → Matrix Shared, find the request, type a new password and press Submit.\n` +
        `The new login is emailed to them at ${email}.\n\nIf you don't know about this, you can ignore it.\n`);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: /Email/.test(err.message) ? err.message : "Couldn't send the request: " + err.message });
    }
  });

  // Opening a member's link or QR code: logs them in as that member.
  router.post("/join", async (req, res) => {
    if (tooMany("join:" + (req.ip || "?"), 30)) return res.status(429).json({ error: "Too many tries. Wait a bit." });
    const t = String((req.body && req.body.token) || "");
    const j = await kvdb.get(pool, joinKey(t)).catch(() => null);
    let o = null;
    try { o = j && JSON.parse(j); } catch {}
    if (!o || o.exp < Date.now()) return res.status(404).json({ error: "This Matrix Shared link has expired. Ask your host for a new one." });
    const m = parseIdentity(o.identity);
    if (!m || !(await getUser(m.prefix))) return res.status(404).json({ error: "This account no longer exists." });
    res.json({ identity: m.identity, session: await sessions.start(m, await getUser(m.prefix)) });
  });

  return router;
}

module.exports = { createSharedRouter };
