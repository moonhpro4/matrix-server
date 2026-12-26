// Admin tools for the official Matrix account: list everyone, ban, verify.
// Locked with ADMIN_PASSWORD, which lives only in the server's settings (never in the app).
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");
const { purgeAccount, parseIdentity } = require("./accounts");
const { hashPassword, userJson, parseLoose } = require("./session");

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const TOKEN_DAYS = 7;
const OFFICIAL = "matrix@matrix.open.app";

// Keys only the admin may write (the open /kv API refuses them).
const adminOnly = (key) => /^(banned|server|shared):/.test(String(key));

const sha = (s) => crypto.createHash("sha256").update(String(s)).digest();
const tokenKey = () => sha("matrix-admin-token:" + ADMIN_PASSWORD);
const sign = (exp) => crypto.createHmac("sha256", tokenKey()).update(String(exp)).digest("base64url");

function makeToken() {
  const exp = Date.now() + TOKEN_DAYS * 86400 * 1000;
  return `${exp}.${sign(exp)}`;
}

function tokenOk(token) {
  const [exp, sig] = String(token || "").split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const want = Buffer.from(sign(exp));
  const got = Buffer.from(sig);
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

// user:<subdomain>:<username>  <->  username@subdomain
const keyToId = (key) => {
  const [, sub, ...user] = key.split(":");
  return `${user.join(":")}@${sub}`;
};
const idToPrefix = (id) => {
  const s = String(id || "").trim().toLowerCase();
  const at = s.lastIndexOf("@");
  if (at < 1 || at === s.length - 1) return null;
  return `${s.slice(at + 1)}:${s.slice(0, at)}`;
};

function createAdminRouter(pool, removeFile) {
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));

  // Slow down password guessing.
  const tries = new Map();
  function tooManyTries(ip) {
    const now = Date.now();
    const recent = (tries.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
    tries.set(ip, recent);
    return recent.length >= 10;
  }

  router.post("/login", (req, res) => {
    if (!ADMIN_PASSWORD) return res.status(503).json({ error: "Admin isn't set up yet: add ADMIN_PASSWORD in the server settings." });
    const ip = req.ip || "unknown";
    if (tooManyTries(ip)) return res.status(429).json({ error: "Too many tries. Wait 15 minutes." });
    const given = sha((req.body && req.body.password) || "");
    if (!crypto.timingSafeEqual(given, sha(ADMIN_PASSWORD))) {
      tries.get(ip).push(Date.now());
      return res.status(401).json({ error: "Wrong admin password." });
    }
    res.json({ token: makeToken(), days: TOKEN_DAYS });
  });

  router.use((req, res, next) => {
    const auth = String(req.headers.authorization || "");
    if (!ADMIN_PASSWORD || !tokenOk(auth.replace(/^Bearer\s+/i, ""))) {
      return res.status(401).json({ error: "Please log in to the admin panel again." });
    }
    next();
  });

  // Everyone on Matrix, 50 at a time, optionally filtered by text.
  router.get("/users", async (req, res) => {
    try {
      const q = String(req.query.q || "").trim().toLowerCase();
      const offset = Math.max(0, Number(req.query.offset) || 0);
      const like = `%${q.replace(/[\\%_]/g, (c) => "\\" + c)}%`;
      // Search "name@sub" too: compare against the key's parts in either order.
      const where = `key LIKE 'user:%' AND (split_part(key, ':', 3) || '@' || split_part(key, ':', 2)) LIKE $1`;
      const [rows, count, bannedCount] = await Promise.all([
        pool.query(`SELECT key, value, zdata FROM kv_store WHERE ${where} ORDER BY updated_at DESC LIMIT 50 OFFSET $2`, [like, offset]),
        pool.query(`SELECT count(*) FROM kv_store WHERE ${where}`, [like]),
        pool.query(`SELECT count(*) FROM kv_store WHERE key LIKE 'banned:%'`),
      ]);
      const ids = rows.rows.map((r) => keyToId(r.key));
      const prefixes = ids.map(idToPrefix);
      const [bans, profiles] = await Promise.all([
        pool.query("SELECT key FROM kv_store WHERE key = ANY($1)", [prefixes.map((p) => "banned:" + p)]),
        pool.query("SELECT key, value, zdata FROM kv_store WHERE key = ANY($1)", [prefixes.map((p) => "profile:" + p)]),
      ]);
      const banned = new Set(bans.rows.map((r) => r.key.slice("banned:".length)));
      const names = new Map();
      for (const r of profiles.rows) {
        try { names.set(r.key.slice("profile:".length), JSON.parse(await kvdb.decode(r)).name || ""); } catch {}
      }
      const users = [];
      for (let i = 0; i < rows.rows.length; i++) {
        let rec = {};
        try { rec = JSON.parse(await kvdb.decode(rows.rows[i])); } catch {}
        users.push({
          identity: ids[i],
          name: names.get(prefixes[i]) || "",
          verified: rec.verified === true || rec.verified === "true",
          banned: banned.has(prefixes[i]),
          createdAt: Number(rec.createdAt) || null,
          official: ids[i] === OFFICIAL,
        });
      }
      res.json({ users, total: Number(count.rows[0].count), banned: Number(bannedCount.rows[0].count), offset });
    } catch (err) {
      console.error("GET /admin/users error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  router.post("/verify", async (req, res) => {
    try {
      const prefix = idToPrefix(req.body && req.body.identity);
      if (!prefix) return res.status(400).json({ error: "Use username@subdomain." });
      const key = "user:" + prefix;
      const json = await kvdb.get(pool, key);
      if (!json) return res.status(404).json({ error: "No such account." });
      const on = !!req.body.verified;
      if (!/"verified":\s*(true|false|"true"|"false")/.test(json)) return res.status(500).json({ error: "Unexpected account record." });
      await kvdb.put(pool, key, json.replace(/"verified":\s*(true|false|"true"|"false")/, `"verified":${on}`));
      res.json({ ok: true, verified: on });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.post("/ban", async (req, res) => {
    try {
      const identity = String((req.body && req.body.identity) || "").trim().toLowerCase();
      const prefix = idToPrefix(identity);
      if (!prefix) return res.status(400).json({ error: "Use username@subdomain." });
      if (identity === OFFICIAL) return res.status(400).json({ error: "The official account can't be banned." });
      if (!(await kvdb.get(pool, "user:" + prefix))) return res.status(404).json({ error: "No such account." });
      const key = "banned:" + prefix;
      if (req.body.banned) {
        await kvdb.put(pool, key, JSON.stringify({ at: Date.now(), reason: String(req.body.reason || "").slice(0, 300) }));
      } else {
        await pool.query("DELETE FROM kv_store WHERE key = $1", [key]);
      }
      res.json({ ok: true, banned: !!req.body.banned });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Set a new password for an account (the admin never sees the old one; nobody can).
  // The account can log in with the new password right away; its other sessions stop.
  router.post("/setpassword", async (req, res) => {
    try {
      const who = parseIdentity(req.body && req.body.identity);
      if (!who) return res.status(400).json({ error: "Use username@subdomain." });
      const newPassword = String((req.body && req.body.newPassword) || "");
      if (newPassword.length < 6) return res.status(400).json({ error: "New password must be at least 6 characters." });
      const raw = await kvdb.get(pool, "user:" + who.prefix);
      if (!raw) return res.status(404).json({ error: "No such account." });
      const u = parseLoose(raw);
      if (!u || !u.username) return res.status(500).json({ error: "Unexpected account record." });
      await kvdb.put(pool, "user:" + who.prefix, userJson({ ...u, passwordHash: hashPassword(newPassword) }));
      res.json({ ok: true });
    } catch (err) {
      console.error("POST /admin/setpassword error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  // Deletes an account and everything it owns, for good.
  router.post("/delete", async (req, res) => {
    try {
      const who = parseIdentity(req.body && req.body.identity);
      if (!who) return res.status(400).json({ error: "Use username@subdomain." });
      if (who.identity === OFFICIAL) return res.status(400).json({ error: "The official account can't be deleted." });
      if (!(await kvdb.get(pool, "user:" + who.prefix))) return res.status(404).json({ error: "No such account." });
      res.json({ ok: true, ...(await purgeAccount(pool, who, removeFile)) });
    } catch (err) {
      console.error("POST /admin/delete error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  return router;
}

module.exports = { createAdminRouter, adminOnly };
