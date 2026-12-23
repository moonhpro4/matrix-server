// Matrix Files: a USB drive paired to one account. The USB app logs in with the account
// password (first factor) and then the owner's phone approves by matching a number shown on
// the USB (second factor). The phone proves itself with a secret it got when it turned Matrix
// Files on: the first phone claims the account, and the password alone can't claim it again. Once paired, the drive holds a token and pulls files the owner
// sends to it. All the pairing/token/inbox state lives in private server: keys.
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");
const { parseIdentity } = require("./accounts");
const { sendEmail } = require("./email");

const PAIR_TTL_MS = 5 * 60 * 1000;   // a pending pairing is good for 5 minutes
const RESET_WAIT_MS = Number(process.env.DRIVE_RESET_WAIT_MS) || 24 * 3600 * 1000; // before a new phone can take over
const INBOX_MAX = 500;               // most files queued for one drive at once

function createDriveRouter(pool, sessions, files, { onLogin = () => {}, onReset = () => {} } = {}) {
  const router = express.Router();
  router.use(express.json({ limit: "1mb" }));

  const reqKey = (id) => "server:drivepair:" + id;
  const acctKey = (prefix) => "server:drivepairacct:" + prefix;
  const tokenKey = (t) => "server:drivetoken:" + t;
  const currentKey = (prefix) => "server:drivecurrent:" + prefix;
  const inboxKey = (prefix) => "server:driveinbox:" + prefix;
  const spaceKey = (prefix) => "server:drivespace:" + prefix;
  const phoneKey = (prefix) => "server:drivephone:" + prefix;
  const SEND_IDLE_MS = 24 * 3600 * 1000; // a send whose phone went quiet this long is dropped

  // Drives wait on an open request and hear about changes at once.
  const boot = crypto.randomBytes(4).toString("hex");
  const versions = new Map(), waiting = new Map(), lastSeen = new Map();
  const version = (prefix) => boot + "-" + (versions.get(prefix) || 0);
  const nudge = (prefix) => {
    versions.set(prefix, (versions.get(prefix) || 0) + 1);
    for (const wake of [...(waiting.get(prefix) || [])]) wake();
  };
  const saveInbox = async (prefix, list) => {
    await save(inboxKey(prefix), list);
    nudge(prefix);
  };
  const change = (prefix, ms) => new Promise((done) => {
    const set = waiting.get(prefix) || new Set();
    waiting.set(prefix, set);
    const wake = () => { clearTimeout(t); set.delete(wake); if (!set.size) waiting.delete(prefix); done(); };
    const t = setTimeout(wake, ms);
    set.add(wake);
  });
  const sha = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");

  const load = async (key) => { const j = await kvdb.get(pool, key); if (!j) return null; try { return JSON.parse(j); } catch { return null; } };
  const save = (key, obj) => kvdb.put(pool, key, JSON.stringify(obj));
  const del = (key) => pool.query("DELETE FROM kv_store WHERE key = $1", [key]);

  // Checks the account password, with the same limit on guesses as logging in. Answers the
  // request itself when it's wrong.
  async function verify(req, res) {
    const ok = await sessions.check(req.body || {}, res, req);
    return ok ? ok.who : null;
  }

  // One change to an account's queue at a time, so files sent together aren't lost.
  const lines = new Map();
  function inLine(prefix, fn) {
    const run = (lines.get(prefix) || Promise.resolve()).then(fn, fn), end = run.catch(() => {});
    lines.set(prefix, end);
    end.then(() => { if (lines.get(prefix) === end) lines.delete(prefix); });
    return run;
  }

  // Checks the phone's secret. The password is deliberately not accepted here.
  async function phone(account, secret) {
    const who = parseIdentity(account);
    if (!who || !/^[a-f0-9]{64}$/.test(String(secret || ""))) return null;
    const rec = await load(phoneKey(who.prefix));
    if (!rec) return null;
    return crypto.timingSafeEqual(Buffer.from(rec.hash, "hex"), Buffer.from(sha(secret), "hex")) ? who : null;
  }

  // Resolves a drive token (from "Authorization: Bearer <token>") to its account.
  async function drive(req) {
    const auth = String(req.headers.authorization || "");
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token || !/^[a-f0-9]{48}$/.test(token)) return null;
    const rec = await load(tokenKey(token));
    return rec ? { ...rec, token } : null;
  }

  function twoDigits() { return crypto.randomInt(10, 100); }

  // ---- The owner's phone ----

  // Turning Matrix Files on. Only the first phone can do this; the secret is shown once.
  router.post("/phone/claim", async (req, res) => {
    try {
      const who = await verify(req, res);
      if (!who) return;
      const secret = crypto.randomBytes(32).toString("hex");
      const r = await pool.query(
        "INSERT INTO kv_store (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
        [phoneKey(who.prefix), JSON.stringify({ hash: sha(secret), at: Date.now() })]
      );
      if (!r.rowCount) return res.status(409).json({ error: "Matrix Files is already on for this account on another phone.", other: true });
      res.json({ secret });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // Lost phone: a new phone asks to take over with the password, waits a day, and then gets it.
  // The old phone is told and can stop it, so a stolen password alone can't do this quietly.
  // Changing the password also stops it.
  const resetKey = (prefix) => "server:drivereset:" + prefix;
  const pwTag = async (prefix) => sha("reset:" + ((await load("user:" + prefix)) || {}).passwordHash);
  router.post("/phone/reset", async (req, res) => {
    try {
      const who = await verify(req, res);
      if (!who) return;
      if (!(await load(phoneKey(who.prefix)))) return res.status(409).json({ error: "Matrix Files isn't on yet. Just turn it on." });
      const ticket = crypto.randomBytes(32).toString("hex"), readyAt = Date.now() + RESET_WAIT_MS;
      await save(resetKey(who.prefix), { hash: sha(ticket), readyAt, pw: await pwTag(who.prefix) });
      onReset(who.identity);
      const u = await load("user:" + who.prefix);
      if (u && u.email) sendEmail(u.email, "A new phone wants to use Matrix Files",
        `A new phone asked to take over Matrix Files for ${who.identity}. It can do that in 24 hours.\n\n` +
        `If this was you, you don't need to do anything.\nIf it wasn't, change your Matrix password now. That stops it.\n`).catch((e) => console.error("reset email:", e.message));
      res.json({ ticket, readyAt, waitMs: RESET_WAIT_MS });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });
  router.post("/phone/reset/finish", async (req, res) => {
    try {
      const { account, ticket } = req.body || {};
      const who = parseIdentity(account), r = who && (await load(resetKey(who.prefix)));
      if (!r || r.hash !== sha(ticket) || r.pw !== (await pwTag(who.prefix))) return res.status(410).json({ error: "This request was stopped. You can ask again." });
      if (Date.now() < r.readyAt) return res.status(425).json({ error: "Not yet.", waitMs: r.readyAt - Date.now() });
      if (!(await pool.query("DELETE FROM kv_store WHERE key = $1", [resetKey(who.prefix)])).rowCount) return res.status(410).json({ error: "This request was stopped. You can ask again." });
      const secret = crypto.randomBytes(32).toString("hex");
      await inLine(who.prefix, async () => {
        // The old phone, its drive and anything still waiting for that drive are all let go.
        const cur = await load(currentKey(who.prefix));
        if (cur) await del(tokenKey(cur.token));
        for (const k of [currentKey, inboxKey, spaceKey, acctKey]) await del(k(who.prefix));
        nudge(who.prefix); // the old drive hears it at once
        await save(phoneKey(who.prefix), { hash: sha(secret), at: Date.now() });
      });
      res.json({ secret });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });
  // Needs the old phone and the password, so a thief holding the phone can't keep you out.
  router.post("/phone/reset/stop", async (req, res) => {
    try {
      const { account, secret } = req.body || {};
      if (!(await phone(account, secret))) return res.status(401).json({ error: "This phone can't manage that drive." });
      const who = await verify(req, res);
      if (!who) return;
      await del(resetKey(who.prefix));
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Pairing ----

  // The USB app starts pairing with the account password. A number is shown on the USB; the
  // owner's phone must pick it to finish. (Password alone is never enough to pair.)
  router.post("/pair/start", async (req, res) => {
    try {
      const who = await verify(req, res);
      if (!who) return;
      if (!(await load(phoneKey(who.prefix)))) return res.status(409).json({ error: "Turn on Matrix Files in the app on your phone first." });
      const requestId = crypto.randomBytes(16).toString("hex");
      const code = twoDigits();
      const choices = new Set([code]);
      while (choices.size < 3) choices.add(twoDigits());
      const driveId = crypto.randomBytes(8).toString("hex");
      await save(reqKey(requestId), {
        prefix: who.prefix, account: who.identity, code,
        choices: [...choices].sort(() => Math.random() - 0.5),
        status: "pending", createdAt: Date.now(), driveId, token: null,
      });
      await save(acctKey(who.prefix), { requestId, at: Date.now() });
      onLogin(who.identity); // the phone buzzes: "is this you?"
      res.json({ requestId, number: code, driveId });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // The USB app polls this until the owner approves (or denies). requestId is the secret.
  router.get("/pair/poll/:requestId", async (req, res) => {
    try {
      const r = await load(reqKey(req.params.requestId));
      if (!r) return res.json({ status: "gone" });
      if (r.status === "pending" && Date.now() - r.createdAt > PAIR_TTL_MS) return res.json({ status: "expired" });
      if (r.status === "approved") {
        await del(reqKey(req.params.requestId)); // one-time hand-off of the token
        return res.json({ status: "approved", driveToken: r.token, driveId: r.driveId });
      }
      res.json({ status: r.status });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // The phone asks whether a drive login is waiting (and gets the numbers to choose from).
  router.post("/pair/pending", async (req, res) => {
    try {
      const { account, secret } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      const ptr = await load(acctKey(who.prefix));
      const r = ptr ? await load(reqKey(ptr.requestId)) : null;
      if (!r || r.status !== "pending" || Date.now() - r.createdAt > PAIR_TTL_MS) return res.json({ pending: false });
      res.json({ pending: true, requestId: ptr.requestId, choices: r.choices });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // "Yes, this is me" + the number from the USB screen. Right number → a drive token is minted.
  router.post("/pair/approve", async (req, res) => {
    try {
      const { account, secret, requestId, pick } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      const r = await load(reqKey(requestId));
      if (!r || r.prefix !== who.prefix || r.status !== "pending") return res.status(410).json({ error: "This login request is no longer waiting." });
      if (Date.now() - r.createdAt > PAIR_TTL_MS) return res.status(410).json({ error: "The login request timed out." });
      if (Number(pick) !== r.code) {
        // One try only: a guess ends this login.
        r.status = "denied"; await save(reqKey(requestId), r); await del(acctKey(who.prefix));
        return res.json({ ok: false, error: "That's not the number on the drive. The login was cancelled." });
      }
      await del(spaceKey(who.prefix));
      const old = await load(currentKey(who.prefix));
      if (old) await del(tokenKey(old.token)); // one drive at a time: the old one stops working
      const token = crypto.randomBytes(24).toString("hex");
      r.status = "approved"; r.token = token;
      await save(reqKey(requestId), r);
      await save(tokenKey(token), { prefix: who.prefix, account: who.identity, driveId: r.driveId, createdAt: Date.now() });
      nudge(who.prefix);
      await save(currentKey(who.prefix), { token, driveId: r.driveId, at: Date.now() });
      await del(acctKey(who.prefix));
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // "No, that's not me" → the USB login is refused.
  router.post("/pair/deny", async (req, res) => {
    try {
      const { account, secret, requestId } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      const r = await load(reqKey(requestId));
      if (r && r.prefix === who.prefix) { r.status = "denied"; await save(reqKey(requestId), r); }
      await del(acctKey(who.prefix));
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // Is a drive currently paired to this account? (For the phone's Matrix Files screen.)
  router.post("/status", async (req, res) => {
    try {
      const { account, secret } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      const cur = await load(currentKey(who.prefix));
      const inbox = (await load(inboxKey(who.prefix))) || [];
      const reset = await load(resetKey(who.prefix));
      const resetIn = reset && reset.pw === (await pwTag(who.prefix)) ? Math.max(0, reset.readyAt - Date.now()) : null;
      res.json({ resetIn, paired: !!cur, driveId: cur ? cur.driveId : null, queued: inbox.length, queuedIds: inbox.map((f) => f.fileId), room: cur ? await room(who.prefix, inbox) : null, maxFile: ((await load(spaceKey(who.prefix))) || {}).maxFile || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // Unpair / wipe the drive's access (from the phone).
  router.post("/unpair", async (req, res) => {
    try {
      const { account, secret } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      const cur = await load(currentKey(who.prefix));
      if (cur) await del(tokenKey(cur.token));
      await del(currentKey(who.prefix));
      nudge(who.prefix);
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Sending files to the drive ----

  const cleanDest = (dest) => String(dest || "").replace(/\\/g, "/").split("/").map((p) => p.trim())
    .filter((p) => p && p !== "." && p !== "..").join("/").slice(0, 200);

  // Room for one more file: what the drive last said is free, less what's already on its way.
  // Null until a drive has reported in.
  async function room(prefix, list) {
    const s = await load(spaceKey(prefix));
    if (!s) return null;
    return Math.max(0, Math.min(s.free - list.reduce((n, f) => n + f.size, 0), s.maxFile || Infinity));
  }

  // The phone sends a file (already uploaded via /files) to its drive, with where to put it.
  router.post("/inbox/send", async (req, res) => {
    try {
      const { account, secret, fileId, pieces, name, size, mime, dest } = req.body || {};
      const who = await phone(account, secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      if (!/^[a-f0-9]{32}$/.test(String(fileId || ""))) return res.status(400).json({ error: "Bad file id." });
      // A big file comes as several uploads, in order. The first one's id stands for the file.
      const parts = Array.isArray(pieces) && pieces.length ? pieces.map(String) : [fileId];
      if (parts.length > 20000 || parts[0] !== fileId || parts.some((p) => !/^[a-f0-9]{32}$/.test(p))) return res.status(400).json({ error: "Bad file pieces." });
      if (!Number.isSafeInteger(size) || size < 1) return res.status(400).json({ error: "Bad file size." });
      const cur = await load(currentKey(who.prefix));
      if (!cur) return res.status(409).json({ error: "No drive is paired." });
      await inLine(who.prefix, async () => {
        const list = (await load(inboxKey(who.prefix))) || [];
        if (list.length >= INBOX_MAX) return res.status(429).json({ error: "The drive's queue is full." });
        const left = await room(who.prefix, list);
        if (left !== null && size > left) return res.status(413).json({ error: "That file doesn't fit on the drive." });
        // Keep the destination inside the drive: no absolute paths, no "..".
        const folder = cleanDest(dest);
        list.push({ fileId, pieces: parts, name: String(name || "file").slice(0, 200), size: Number(size) || 0, mime: String(mime || "application/octet-stream").slice(0, 100), dest: folder, at: Date.now() });
        await saveInbox(who.prefix, list);
        res.json({ ok: true, queued: list.length });
      });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Sending while the drive is already saving ----
  // The file is announced first. The drive takes its pieces from the phone itself when both are
  // on the same network (encrypted with [key]), or from the cloud as each one lands there.
  const PRIVATE = /^(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}:\d{2,5}$/;
  const pieceSize = (f, i) => Math.min(f.pieceSize, f.size - i * f.pieceSize);
  const forPhone = (path, fn) => router.post(path, async (req, res) => {
    try {
      const b = req.body || {}, who = await phone(b.account, b.secret);
      if (!who) return res.status(401).json({ error: "This phone can't manage that drive." });
      await fn(who.prefix, b, res);
    } catch (e) { console.error("drive" + path + ":", e.message); if (!res.headersSent) res.status(500).json({ error: "Server error. Try again." }); }
  });
  const find = async (prefix, id) => ((await load(inboxKey(prefix))) || []).find((f) => f.v === 2 && f.fileId === id);

  forPhone("/send/start", async (prefix, b, res) => {
    const size = b.size, piece = b.pieceSize;
    if (!Number.isSafeInteger(size) || size < 1) return res.status(400).json({ error: "Bad file size." });
    if (!Number.isSafeInteger(piece) || piece < 1024 || piece > 64 * 1048576 || Math.ceil(size / piece) > 40000) return res.status(400).json({ error: "Bad piece size." });
    if (!/^[A-Za-z0-9+/]{43}=$/.test(String(b.key))) return res.status(400).json({ error: "Bad key." });
    await inLine(prefix, async () => {
      if (!(await load(currentKey(prefix)))) return res.status(409).json({ error: "No drive is paired." });
      const list = (await load(inboxKey(prefix))) || [];
      if (list.length >= INBOX_MAX) return res.status(429).json({ error: "The drive's queue is full." });
      const left = await room(prefix, list);
      if (left !== null && size > left) return res.status(413).json({ error: "That file doesn't fit on the drive." });
      const fileId = crypto.randomBytes(16).toString("hex");
      list.push({
        v: 2, fileId, name: String(b.name || "file").slice(0, 200), size, pieceSize: piece, dest: cleanDest(b.dest),
        pieces: Array(Math.ceil(size / piece)).fill(null), key: b.key,
        lan: (Array.isArray(b.lan) ? b.lan : []).map(String).filter((a) => PRIVATE.test(a)).slice(0, 6), want: null, at: Date.now(),
      });
      await saveInbox(prefix, list);
      res.json({ fileId, online: Date.now() - (lastSeen.get(prefix) || 0) < 40000 });
    });
  });
  // Links for the next pieces, to upload straight to the cloud. No bucket: { relay: true }.
  forPhone("/send/links", async (prefix, b, res) => {
    const f = await find(prefix, b.fileId);
    if (!f) return res.status(410).json({ error: "gone" });
    const wanted = (Array.isArray(b.indexes) ? b.indexes : []).filter((i) => Number.isInteger(i) && i >= 0 && i < f.pieces.length).slice(0, 16);
    const links = await Promise.all(wanted.map(async (index) => { const l = await files.startDirect(pieceSize(f, index)); return l && { index, ...l }; }));
    res.json(links.some((l) => !l) ? { relay: true } : { links });
  });
  forPhone("/send/ready", async (prefix, b, res) => {
    const f = await find(prefix, b.fileId), i = b.index;
    if (!f) return res.status(410).json({ error: "gone" });
    if (!Number.isInteger(i) || i < 0 || i >= f.pieces.length || !(await files.confirm(b.piece, pieceSize(f, i)))) return res.status(409).json({ error: "That piece didn't arrive." });
    await inLine(prefix, async () => {
      const list = (await load(inboxKey(prefix))) || [], g = list.find((x) => x.fileId === f.fileId);
      if (!g) return res.status(410).json({ error: "gone" });
      g.pieces[i] = b.piece; g.at = Date.now();
      if (g.want) g.want = g.want.filter((x) => x !== i);
      await saveInbox(prefix, list);
      res.json({ ok: true });
    });
  });
  // gone: the drive has saved it. want: pieces the drive couldn't get from the phone directly.
  forPhone("/send/state", async (prefix, b, res) => {
    const f = await find(prefix, b.fileId);
    res.json(f ? { gone: false, want: f.want } : { gone: true });
  });
  forPhone("/send/cancel", async (prefix, b, res) => {
    await inLine(prefix, async () => saveInbox(prefix, ((await load(inboxKey(prefix))) || []).filter((f) => !(f.v === 2 && f.fileId === b.fileId))));
    res.json({ ok: true });
  });
  // The drive lost its direct line to the phone: these have to come through the cloud.
  router.post("/inbox/want", async (req, res) => {
    try {
      const d = await drive(req);
      if (!d) return res.status(401).json({ error: "Not a paired drive." });
      const b = req.body || {};
      await inLine(d.prefix, async () => {
        const list = (await load(inboxKey(d.prefix))) || [], f = list.find((x) => x.v === 2 && x.fileId === b.fileId);
        if (f) {
          f.want = (Array.isArray(b.want) ? b.want : []).filter((i) => Number.isInteger(i) && i >= 0 && i < f.pieces.length && !f.pieces[i]);
          await saveInbox(d.prefix, list);
        }
        res.json({ ok: !!f });
      });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // The USB app pulls the list of files waiting for it. With ?v=2&since=… it's answered as soon
  // as something changes, or after 25 seconds.
  router.get("/inbox", async (req, res) => {
    try {
      const d = await drive(req);
      if (!d) return res.status(401).json({ error: "Not a paired drive." });
      const free = Number(req.query.free), maxFile = Number(req.query.maxFile) || 0;
      if (Number.isSafeInteger(free) && free >= 0) {
        const s = await load(spaceKey(d.prefix)); // saved only when it changes
        if (!s || s.free !== free || s.maxFile !== maxFile) await save(spaceKey(d.prefix), { free, maxFile });
      }
      const isNew = req.query.v === "2";
      if (isNew) {
        lastSeen.set(d.prefix, Date.now());
        if (req.query.since === version(d.prefix)) await change(d.prefix, 25000);
        lastSeen.set(d.prefix, Date.now());
        if (!(await drive(req))) return res.status(401).json({ error: "Not a paired drive." }); // unpaired meanwhile
      }
      const seen = version(d.prefix);
      let list = (await load(inboxKey(d.prefix))) || [];
      const quiet = (f) => f.v === 2 && f.pieces.includes(null) && Date.now() - f.at > SEND_IDLE_MS;
      if (list.some(quiet)) await inLine(d.prefix, async () => { list = ((await load(inboxKey(d.prefix))) || []).filter((f) => !quiet(f)); await saveInbox(d.prefix, list); });
      res.json({ version: seen, files: isNew ? list : list.filter((f) => f.v !== 2 || !f.pieces.includes(null)) /* older USB app: whole files only */ });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // The USB app says "I've written this one to the drive" → it leaves the queue.
  router.post("/inbox/ack", async (req, res) => {
    try {
      const d = await drive(req);
      if (!d) return res.status(401).json({ error: "Not a paired drive." });
      const fileId = String((req.body || {}).fileId || "");
      await inLine(d.prefix, async () => {
        const list = (await load(inboxKey(d.prefix))) || [];
        const next = list.filter((f) => f.fileId !== fileId);
        await saveInbox(d.prefix, next);
        res.json({ ok: true, queued: next.length });
      });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  return router;
}

module.exports = { createDriveRouter };
