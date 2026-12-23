
// Prefer IPv4 when a hostname has both: some hosts can't reach IPv6.
require("dns").setDefaultResultOrder("ipv4first");

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const { createFilesRouter, storageConfigured, diskInfo, MAX_FILE_BYTES } = require("./files");
const s3 = require("./s3store");
const kvdb = require("./kvdb");
const { createAdminRouter, adminOnly } = require("./admin");
const { createAccountRouter } = require("./accounts");
const { createMeetRouter } = require("./meet");
const { createSharedRouter } = require("./shared");
const { createDriveRouter } = require("./drive");
const { createPush } = require("./push");
// Checked once at start (not on every ping: the bucket's free plan counts requests).
let bucketStatus = "checking";
if (s3.enabled()) {
  s3.check().then((r) => {
    bucketStatus = r;
    console.log("File buckets:", bucketStatus);
  });
}
const { createEmailRouter, emailConfigured } = require("./email");

const app = express();
const PORT = process.env.PORT || 3000;

// Behind Render's proxy: needed so req.ip is the real client IP.
app.set("trust proxy", 1);

function cleanDatabaseUrl(raw) {
  let s = String(raw || "").trim().replace(/^['"]|['"]$/g, "").trim();
  if (!s) return s;
  try {
    const u = new URL(s);
    u.searchParams.delete("channel_binding");
    u.searchParams.delete("sslmode"); // SSL is decided by DB_SSL below
    return u.toString();
  } catch {
    return s;
  }
}
const DATABASE_URL = cleanDatabaseUrl(process.env.DATABASE_URL);
const useSsl =
  process.env.DB_SSL === "true" ||
  (process.env.DB_SSL !== "false" && /neon\.tech|supabase|sslmode=require/i.test(String(process.env.DATABASE_URL)));

// Show which host we connect to (never the password) so logs are useful.
try {
  const u = new URL(DATABASE_URL);
  console.log(`Database host: ${u.hostname}  db: ${u.pathname.slice(1)}  ssl: ${useSsl}`);
} catch {
  console.error("DATABASE_URL is missing or not a valid URL");
}

// Some errors (e.g. AggregateError from failed IPv4+IPv6 attempts) have
// an empty .message, which made the old logs say nothing at all.
function describeError(err) {
  if (!err) return "unknown error";
  const parts = [err.message, err.code, err.address && `${err.address}:${err.port}`].filter(Boolean);
  if (Array.isArray(err.errors)) parts.push(...err.errors.map(describeError));
  return parts.join(" | ") || String(err);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  connectionTimeoutMillis: 15000,
  ssl: useSsl ? { rejectUnauthorized: false } : false,
  max: 10,
});

// Hosted Postgres drops idle connections. Without this handler an idle
// disconnect emits an unhandled 'error' event and crashes the process.
pool.on("error", (err) => {
  console.error("Idle Postgres client error (ignored, pool will reconnect):", err.message);
});

// Open CORS - this is meant to be freely usable by any app/website.
app.use(cors());

// File relay (see files.js): chunks are streamed to disk, never held in RAM.
const { createSessions } = require("./session");
const sessions = createSessions(pool);
console.log("Login check:", sessions.locked ? "on" : "off (AUTH_LOCK isn't on): only counting what it would refuse");
app.use("/session", sessions.router);
const filesRouter = createFilesRouter(pool, sessions.signedIn);
app.use("/files", filesRouter);
app.use("/account", createAccountRouter(pool, filesRouter.removeFile));
app.use("/auth", createEmailRouter(pool));
app.use("/admin", createAdminRouter(pool, filesRouter.removeFile));
const meetRouter = createMeetRouter(pool);
app.use("/meet", meetRouter);
app.use("/shared", createSharedRouter(pool, sessions));
const push = createPush(pool, sessions);
app.use("/drive", createDriveRouter(pool, sessions, filesRouter, { onLogin: push.driveLogin, onReset: push.driveReset }));
app.use("/push", push.router);
console.log("Push notifications:", push.enabled() ? "on" : "off (no FIREBASE_SERVICE_ACCOUNT)");

// Connection servers for calls and meetings. With CF_TURN_KEY_ID and CF_TURN_KEY_SECRET set,
// this includes Cloudflare's TURN relay (for networks where devices can't connect directly),
// with short-lived passwords so the key itself never leaves the server.
const STUN = [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] }];
const { createTurnPool } = require("./turnpool");
const turnPool = createTurnPool();
const backup = require("./backup");
if (turnPool.enabled()) {
  turnPool.check();
  setInterval(() => turnPool.check(), 6 * 3600e3).unref();
}
let turnCache = { at: 0, servers: null };
const turnHits = new Map();
app.get("/turn", async (req, res) => {
  // A TURN service with fixed accounts (e.g. ExpressTurn): TURN_URLS plus TURN_USERNAME/TURN_PASSWORD
  // and/or TURN_ACCOUNTS. Only accounts the relay accepted are handed out (see turnpool.js).
  if (turnPool.enabled()) return res.json({ iceServers: [...STUN, ...turnPool.servers()], relay: true });
  const id = process.env.CF_TURN_KEY_ID, secret = process.env.CF_TURN_KEY_SECRET;
  if (!id || !secret) return res.json({ iceServers: STUN, relay: false });
  const ip = req.ip || "?";
  const recent = (turnHits.get(ip) || []).filter((t) => Date.now() - t < 3600e3);
  turnHits.set(ip, recent);
  if (recent.length >= 120) return res.json({ iceServers: STUN, relay: false });
  recent.push(Date.now());
  try {
    if (!turnCache.servers || Date.now() - turnCache.at > 6 * 3600e3) {
      const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${id}/credentials/generate-ice-servers`, {
        method: "POST",
        headers: { Authorization: "Bearer " + secret, "Content-Type": "application/json" },
        body: JSON.stringify({ ttl: 86400 }),
      });
      if (!r.ok) throw new Error("Cloudflare TURN said " + r.status);
      const d = await r.json();
      const list = Array.isArray(d.iceServers) ? d.iceServers : d.iceServers ? [d.iceServers] : [];
      // Browsers block port 53, so leave those addresses out.
      const servers = list.map((s) => ({ ...s, urls: [].concat(s.urls).filter((u) => !/:53(\?|$)/.test(u)) })).filter((s) => s.urls.length);
      turnCache = { at: Date.now(), servers };
    }
    res.json({ iceServers: [...STUN, ...turnCache.servers], relay: true });
  } catch (err) {
    console.error("TURN credentials failed:", err.message);
    res.json({ iceServers: STUN, relay: false });
  }
});

// QR code image for a link (Matrix Shared invites, meeting links).
const QRCode = require("qrcode");
app.get("/qr.png", async (req, res) => {
  const text = String(req.query.text || "");
  if (!text || text.length > 600) return res.status(400).send("Bad text");
  try {
    const png = await QRCode.toBuffer(text, { width: 512, margin: 2, errorCorrectionLevel: "M" });
    res.set("Content-Type", "image/png").set("Cache-Control", "public, max-age=86400").send(png);
  } catch (err) {
    res.status(500).send(err.message);
  }
});

app.use(express.text({ type: "*/*", limit: process.env.KV_BODY_LIMIT || "50mb" }));

let dbReady = false;

function isStorageFull(err) {
  return err && (err.code === "53100" || /size limit|disk full|no space left|exceeded/i.test(err.message || ""));
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS kv_store (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  await kvdb.migrate(pool);
  dbReady = true;
  console.log("Database ready - kv_store table exists.");
  kvdb.compressOld(pool)
    .then((n) => n && console.log(`Compressed ${n} older values.`))
    .catch((err) => console.error("compressing older values failed:", err.message));
}

app.get("/kv/:key", sessions.guardKv, async (req, res) => {
  try {
    if (/^(server|shared):/.test(String(req.params.key))) return res.status(403).send("Private.");
    const value = await kvdb.get(pool, req.params.key);
    if (value === null) {
      return res.status(404).send("Not found");
    }
    res.status(200).send(req.hide ? sessions.hideSecrets(req.who, req.params.key, value) : value);
  } catch (err) {
    console.error("GET /kv error:", err);
    res.status(500).send("Server error: " + err.message);
  }
});

app.put("/kv/:key", sessions.guardKv, async (req, res) => {
  try {
    if (adminOnly(req.params.key)) return res.status(403).send("Only the admin can change this.");
    const value = typeof req.body === "string" ? req.body : String(req.body);
    await kvdb.put(pool, req.params.key, value);
    push.onSaved(req.params.key, value);
    if (req.who && req.params.key.startsWith("messages:")) await sessions.afterMessage(req.who, req.params.key, value).catch((e) => console.error("after message:", e.message));
    res.status(200).send("OK");
  } catch (err) {
    console.error("PUT /kv error:", err);
    // 507 = the database is full (e.g. Neon's free size limit). The app
    // uses this to fall back to a smaller save (contacts only).
    if (isStorageFull(err)) return res.status(507).send("Storage full: " + err.message);
    res.status(500).send("Server error: " + err.message);
  }
});

app.delete("/kv/:key", sessions.guardKv, async (req, res) => {
  try {
    if (adminOnly(req.params.key)) return res.status(403).send("Only the admin can change this.");
    await pool.query("DELETE FROM kv_store WHERE key = $1", [req.params.key]);
    res.status(200).send("OK");
  } catch (err) {
    console.error("DELETE /kv error:", err);
    res.status(500).send("Server error: " + err.message);
  }
});

app.get("/search", sessions.signedIn, async (req, res) => {
  const q = (req.query.q || "").toString().trim().toLowerCase();
  if (!q) return res.status(200).json({ results: [] });

  try {
    // Keys look like: user:<subdomain>:<username>
    // Match if the username portion (after the second colon) contains q.
    const result = await pool.query(
      `SELECT key FROM kv_store
       WHERE key LIKE 'user:%'
       AND split_part(key, ':', 3) LIKE $1
       LIMIT 20`,
      [`%${q}%`]
    );

    const identities = result.rows.map((row) => {
      const parts = row.key.split(":");
      const subdomain = parts[1];
      const username = parts.slice(2).join(":"); // in case username ever contains ':'
      return `${username}@${subdomain}`;
    });

    res.status(200).json({ results: identities });
  } catch (err) {
    console.error("GET /search error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Lists the usernames registered under one subdomain, so the app can find
// the owner of a private subdomain from the subdomain name alone.

app.get("/subdomain/:name/members", sessions.signedIn, async (req, res) => {
  const name = String(req.params.name || "").trim().toLowerCase();
  if (!name) return res.status(400).json({ error: "subdomain required" });
  try {
    const prefix = `user:${name}:`;
    const result = await pool.query(
      `SELECT key FROM kv_store WHERE left(key, $2) = $1 LIMIT 51`,
      [prefix, prefix.length]
    );
    const members = result.rows.map((row) => `${row.key.slice(prefix.length)}@${name}`);
    res.status(200).json({ subdomain: name, members: members.slice(0, 50), more: members.length > 50 });
  } catch (err) {
    console.error("GET /subdomain/:name/members error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.get("/rryyt", async (req, res) => {
  let keyCount = null;
  let dbConnected = false;
  let dbError = null;
  try {
    const result = await pool.query("SELECT COUNT(*) FROM kv_store");
    keyCount = result.rows[0].count;
    dbConnected = true;
  } catch (err) {
    dbConnected = false;
    dbError = describeError(err);
  }

  res.status(200).json({
    service: "matrix-server",
    status: "running",
    dbReady,
    dbConnected,
    keyCount,
    dbError,
    fileStorageConfigured: storageConfigured(),
    fileStorage: s3.enabled()
      ? "bucket (kept for good) with this server as a fast cache"
      : "relay on this server (deleted after the recipient downloads)",
    bucket: s3.enabled() ? bucketStatus : "not configured",
    diskFreeBytes: diskInfo().freeBytes,
    emailConfigured: emailConfigured(),
    maxFileBytes: MAX_FILE_BYTES,
    uptimeSeconds: Math.floor(process.uptime()),
    poweredBy: "https://github.com/moonhpro4/matrix-server",
    usedBy: "https://github.com/moonhpro4/matrix-messenger",
  });
});

app.get("/", (req, res) => {
  res.status(200).json({
    name: "matrix-server",
    description:
      "Open-source, free, unlimited key-value backend. Originally built for Matrix Messenger, free to reuse for anything.",
    endpoints: [
      "GET /kv/:key",
      "PUT /kv/:key",
      "DELETE /kv/:key",
      "GET /search?q=",
      "GET /subdomain/:name/members",
      "POST /auth/magic-link",
      "POST /files/init",
      "PUT /files/:id/chunk?offset=",
      "GET /files/:id/status",
      "POST /files/:id/complete",
      "GET /files/:id",
      "GET /files/:id/download",
      "POST /files/:id/ack",
      "DELETE /files/:id",
      "GET /rryyt",
    ],
    source: "https://github.com/moonhpro4/matrix-server",
  });
});

const httpServer = app.listen(PORT, async () => {
  console.log(`matrix-server listening on port ${PORT}`);
  // Retry: on free hosts the database can take a moment to wake up.
  for (let attempt = 1; !dbReady; attempt++) {
    try {
      await initDb();
    } catch (err) {
      console.error(`Failed to initialize database (attempt ${attempt}):`, describeError(err));
      await new Promise((r) => setTimeout(r, Math.min(30000, attempt * 3000)));
    }
  }
  // Daily backup of accounts and messages to the cloud (once the database is ready).
  backup.start(pool);
});

// Live meeting connections (WebSocket) share the same port.
meetRouter.attach(httpServer);
