
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { Transform } = require("stream");
const { pipeline } = require("stream/promises");
const s3 = require("./s3store");
const kvdb = require("./kvdb");

const MAX_FILE_BYTES = Number(process.env.MAX_FILE_BYTES || 2 * 1024 * 1024 * 1024); // 2 GB
const CHUNK_BYTES = Number(process.env.FILE_CHUNK_BYTES || 8 * 1024 * 1024); // 8 MB
// With a bucket, files are kept for good; without one, 7 days.
const FILE_TTL_MS = Number(process.env.FILE_TTL_HOURS || (s3.enabled() ? 24 * 30 : 24 * 7)) * 3600 * 1000;
// Each bucket has a size limit (S3_LIMIT_GB, S3_2_LIMIT_GB ...). Past 90% the oldest delivered files go first.
const INIT_LIMIT_PER_HOUR = Number(process.env.FILE_INIT_LIMIT_PER_HOUR || 1200);
const FILE_DIR = process.env.FILE_DIR || path.join(os.tmpdir(), "matrix-files");
// Keep this much disk free so the server itself never runs out of space.
const DISK_RESERVE_BYTES = Number(process.env.FILE_DISK_RESERVE_BYTES || 256 * 1024 * 1024);

fs.mkdirSync(FILE_DIR, { recursive: true });

const metaKey = (id) => `filemeta:${id}`;
const filePath = (id) => path.join(FILE_DIR, id);
const ID_RE = /^[a-f0-9]{32}$/;

function storageConfigured() {
  try {
    fs.accessSync(FILE_DIR, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function diskInfo() {
  try {
    const s = fs.statfsSync(FILE_DIR);
    return { freeBytes: s.bavail * s.bsize, totalBytes: s.blocks * s.bsize };
  } catch {
    return { freeBytes: null, totalBytes: null };
  }
}

function sizeOnDisk(id) {
  try {
    return fs.statSync(filePath(id)).size;
  } catch {
    return -1; // missing
  }
}

function cleanFilename(name) {
  const base = String(name || "file").split(/[\\/]/).pop().replace(/[\u0000-\u001f"]/g, "").trim();
  return (base || "file").slice(0, 200);
}

function cleanMime(m) {
  const s = String(m || "").trim().toLowerCase();
  return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(s) && s.length <= 100
    ? s
    : "application/octet-stream";
}

// Tiny in-memory per-IP limiter for /files/init (open server).
const hits = new Map();
function initRateLimit(req, res, next) {
  const now = Date.now();
  const ip = req.ip || "unknown";
  const recent = (hits.get(ip) || []).filter((t) => now - t < 3600 * 1000);
  if (recent.length >= INIT_LIMIT_PER_HOUR) {
    return res.status(429).json({ error: "Too many uploads, try again later" });
  }
  recent.push(now);
  hits.set(ip, recent);
  next();
}

function createFilesRouter(pool, signedIn) {
  const router = express.Router();
  const json = express.json({ limit: "10kb" });
  const uploading = new Set(); // one chunk upload at a time per file (old clients)
  // Newer clients send several parts at once: which parts each file has, and which are arriving.
  const partsDone = new Map();   // id -> Set of part numbers
  const partsActive = new Map(); // id -> Set of part numbers
  const totalParts = (size) => Math.ceil(size / CHUNK_BYTES);

  async function getMeta(id) {
    const v = await kvdb.get(pool, metaKey(id));
    return v ? JSON.parse(v) : null;
  }
  async function setMeta(id, meta) {
    await kvdb.put(pool, metaKey(id), JSON.stringify(meta));
  }
  async function removeFile(id) {
    partsDone.delete(id);
    partsActive.delete(id);
    await fs.promises.rm(filePath(id), { force: true });
    if (s3.enabled()) {
      const meta = await getMeta(id).catch(() => null);
      if (meta && (meta.stored || meta.direct)) {
        const where = meta.bucket || "1";
        try { await s3.remove(where, id); } catch (err) { console.error("bucket delete failed:", id, err.name || err.message); }
        if (meta.stored) bucketUsed.set(where, Math.max(0, (bucketUsed.get(where) || 0) - meta.size));
      }
    }
    await pool.query("DELETE FROM kv_store WHERE key = $1", [metaKey(id)]);
  }

  const hasLocalCopy = (id, meta) => sizeOnDisk(id) === meta.size;
  const available = (id, meta) => !!meta && meta.complete && (hasLocalCopy(id, meta) || !!meta.stored);

  // Bytes in each bucket (worked out by the sweep, kept up to date in between).
  const bucketUsed = new Map();
  // Buckets with the most free room first.
  const bucketsByRoom = () => s3.stores
    .map((b) => ({ name: b.name, room: b.limitBytes - (bucketUsed.get(b.name) || 0) }))
    .sort((a, b) => b.room - a.room);

  // Copy a finished upload into a bucket. The local copy stays until it's delivered.
  const storing = new Set();
  async function storeInBucket(id) {
    if (!s3.enabled() || storing.has(id)) return;
    storing.add(id);
    try {
      let meta = await getMeta(id);
      if (!meta || meta.stored || !hasLocalCopy(id, meta)) return;
      let where = null;
      for (const b of bucketsByRoom()) {
        try {
          await s3.put(b.name, id, filePath(id), meta.mimetype);
          where = b.name;
          break;
        } catch (err) {
          console.error(`bucket ${b.name} upload failed, trying the next:`, id, err.name || err.message);
        }
      }
      if (!where) return; // the sweep tries again later
      bucketUsed.set(where, (bucketUsed.get(where) || 0) + meta.size);
      meta = await getMeta(id);
      if (!meta) { await s3.remove(where, id).catch(() => {}); return; } // deleted meanwhile
      meta.stored = true;
      meta.bucket = where;
      await setMeta(id, meta);
      if (meta.deliveredAt) await fs.promises.rm(filePath(id), { force: true });
    } catch (err) {
      console.error("bucket upload failed (will retry):", id, err.name || err.message);
    } finally {
      storing.delete(id);
    }
  }

  // Old files go, unfinished uploads go, and the bucket is kept under its limit.
  async function sweep() {
    try {
      const r = await pool.query("SELECT key, value, zdata FROM kv_store WHERE key LIKE 'filemeta:%'");
      const known = new Set();
      const inBucket = [];
      for (const row of r.rows) {
        const id = row.key.slice("filemeta:".length);
        let meta = null;
        try { meta = JSON.parse(await kvdb.decode(row)); } catch {}
        // Files saved in a bucket are kept for good (plenty of room on the cloud). Only
        // abandoned uploads that never made it into a bucket expire after FILE_TTL.
        if (!meta || (!meta.stored && Date.now() - (meta.createdAt || 0) > FILE_TTL_MS)) {
          await removeFile(id);
          continue;
        }
        known.add(id);
        if (!s3.enabled() || !meta.complete) continue;
        if (!meta.stored && hasLocalCopy(id, meta)) await storeInBucket(id);
        else if (meta.stored && meta.deliveredAt) await fs.promises.rm(filePath(id), { force: true });
        if (meta.stored) inBucket.push({ id, meta });
      }
      for (const b of s3.stores) {
        const mine = inBucket.filter((f) => (f.meta.bucket || "1") === b.name);
        let used = mine.reduce((n, f) => n + f.meta.size, 0);
        bucketUsed.set(b.name, used);
        if (used > b.limitBytes * 0.9) {
          // Running out of room: drop the oldest files that were already delivered.
          const delivered = mine.filter((f) => f.meta.deliveredAt).sort((x, y) => x.meta.deliveredAt - y.meta.deliveredAt);
          for (const f of delivered) {
            if (used <= b.limitBytes * 0.8) break;
            await removeFile(f.id);
            known.delete(f.id);
            used -= f.meta.size;
          }
          bucketUsed.set(b.name, used);
        }
      }
      for (const name of await fs.promises.readdir(FILE_DIR)) {
        if (!known.has(name)) await fs.promises.rm(filePath(name), { force: true });
      }
    } catch (err) {
      console.error("file sweep error:", err.message);
    }
  }
  setTimeout(sweep, 60 * 1000).unref();
  setInterval(sweep, 60 * 60 * 1000).unref();

  function checkId(req, res) {
    if (!ID_RE.test(req.params.id)) {
      res.status(400).json({ error: "bad id" });
      return false;
    }
    return true;
  }

  router.post("/init", signedIn, json, initRateLimit, async (req, res) => {
    try {
      const size = Number(req.body && req.body.size);
      if (!Number.isInteger(size) || size < 1) {
        return res.status(400).json({ error: "size (bytes) is required" });
      }
      if (size > MAX_FILE_BYTES) {
        return res.status(413).json({ error: `File too large (max ${MAX_FILE_BYTES} bytes)` });
      }
      const { freeBytes } = diskInfo();
      if (freeBytes !== null && freeBytes - DISK_RESERVE_BYTES < size) {
        return res.status(507).json({ error: "The server is out of space right now. Try again later." });
      }
      const id = crypto.randomBytes(16).toString("hex");
      await fs.promises.writeFile(filePath(id), Buffer.alloc(0));
      await setMeta(id, {
        filename: cleanFilename(req.body.filename),
        mimetype: cleanMime(req.body.mimetype),
        size,
        createdAt: Date.now(),
        complete: false,
      });
      res.status(200).json({ fileId: id, chunkSize: CHUNK_BYTES, maxBytes: MAX_FILE_BYTES, parallel: true });
    } catch (err) {
      console.error("POST /files/init error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  router.get("/:id/status", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const meta = await getMeta(req.params.id);
      const onDisk = sizeOnDisk(req.params.id);
      if (!meta || onDisk < 0) return res.status(410).json({ error: "gone" });
      const parts = partsDone.get(req.params.id);
      res.status(200).json({ received: onDisk, size: meta.size, complete: !!meta.complete,
        parts: parts ? [...parts] : undefined });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Streams the chunk straight to disk: never buffered in memory.
  router.put("/:id/chunk", async (req, res) => {
    if (!checkId(req, res)) return;
    const id = req.params.id;
    if (uploading.has(id)) return res.status(409).json({ error: "another chunk is uploading" });
    uploading.add(id);
    const done = () => uploading.delete(id);
    try {
      const meta = await getMeta(id);
      const onDisk = sizeOnDisk(id);
      if (!meta || onDisk < 0) {
        done();
        return res.status(410).json({ error: "gone" });
      }
      if (meta.complete) {
        done();
        return res.status(409).json({ error: "already complete" });
      }
      const offset = Number(req.query.offset);
      if (offset !== onDisk) {
        // Client is out of step (e.g. a retried chunk): tell it where to resume.
        done();
        req.resume();
        return res.status(409).json({ error: "wrong offset", received: onDisk });
      }
      const maxThisChunk = Math.min(CHUNK_BYTES, meta.size - onDisk);
      let got = 0;
      const limiter = new Transform({
        transform(buf, _enc, cb) {
          got += buf.length;
          if (got > maxThisChunk) {
            const e = new Error("chunk too large");
            e.status = 413;
            return cb(e);
          }
          cb(null, buf);
        },
      });
      try {
        await pipeline(req, limiter, fs.createWriteStream(filePath(id), { flags: "a" }));
      } catch (err) {
        // Roll back to the last good size so the client can resume cleanly.
        await fs.promises.truncate(filePath(id), onDisk).catch(() => {});
        done();
        if (!res.headersSent) {
          res.status(err.status || 500).json({ error: err.message, received: onDisk });
        }
        if (err.status === 413) req.resume();
        return;
      }
      done();
      res.status(200).json({ received: sizeOnDisk(id), size: meta.size });
    } catch (err) {
      done();
      console.error("PUT /files/:id/chunk error:", err);
      if (!res.headersSent) res.status(500).json({ error: err.message });
    }
  });

  // One part of a file, written at its place in the file. Parts can arrive in any order.
  router.put("/:id/part", async (req, res) => {
    if (!checkId(req, res)) return;
    const id = req.params.id;
    const index = Number(req.query.index);
    let active = null;
    try {
      const meta = await getMeta(id);
      if (!meta || sizeOnDisk(id) < 0) { req.resume(); return res.status(410).json({ error: "gone" }); }
      if (meta.complete) { req.resume(); return res.status(409).json({ error: "already complete" }); }
      const total = totalParts(meta.size);
      if (!Number.isInteger(index) || index < 0 || index >= total) {
        req.resume();
        return res.status(400).json({ error: "bad part number" });
      }
      const done = partsDone.get(id) || new Set();
      partsDone.set(id, done);
      if (done.has(index)) { req.resume(); return res.status(200).json({ parts: done.size, total }); }
      active = partsActive.get(id) || new Set();
      partsActive.set(id, active);
      if (active.has(index)) { req.resume(); active = null; return res.status(409).json({ error: "part already uploading" }); }
      active.add(index);

      const start = index * CHUNK_BYTES;
      const expected = Math.min(CHUNK_BYTES, meta.size - start);
      let got = 0;
      const limiter = new Transform({
        transform(buf, _enc, cb) {
          got += buf.length;
          if (got > expected) return cb(Object.assign(new Error("part too large"), { status: 413 }));
          cb(null, buf);
        },
      });
      await pipeline(req, limiter, fs.createWriteStream(filePath(id), { flags: "r+", start }));
      if (got !== expected) throw Object.assign(new Error("part was cut short"), { status: 400 });
      done.add(index);
      active.delete(index);
      res.status(200).json({ parts: done.size, total });
    } catch (err) {
      if (active) active.delete(index);
      if (err.status === 413) req.resume();
      if (!res.headersSent) res.status(err.status || 500).json({ error: err.message });
    }
  });

  router.post("/:id/complete", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const id = req.params.id;
      const meta = await getMeta(id);
      const onDisk = sizeOnDisk(id);
      if (!meta || onDisk < 0) return res.status(410).json({ error: "gone" });
      const parts = partsDone.get(id);
      if (onDisk !== meta.size || (parts && parts.size !== totalParts(meta.size))) {
        return res.status(409).json({ error: "upload is not finished", received: onDisk, size: meta.size,
          parts: parts ? [...parts] : undefined });
      }
      partsDone.delete(id);
      partsActive.delete(id);
      meta.complete = true;
      await setMeta(id, meta);
      storeInBucket(id);
      res.status(200).json({ fileId: id, filename: meta.filename, mimetype: meta.mimetype, size: meta.size });
    } catch (err) {
      console.error("POST /files/:id/complete error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  router.get("/:id", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const meta = await getMeta(req.params.id);
      if (!available(req.params.id, meta)) return res.status(410).json({ error: "gone" });
      res.status(200).json({ fileId: req.params.id, filename: meta.filename, mimetype: meta.mimetype, size: meta.size });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.get("/:id/download", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const id = req.params.id;
      const meta = await getMeta(id);
      if (!available(id, meta)) {
        return res.status(410).send("This file is no longer on the server. Ask the sender to resend it.");
      }
      res.setHeader("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(meta.filename)}`);
      if (hasLocalCopy(id, meta)) {
        return res.sendFile(filePath(id), { headers: { "Content-Type": meta.mimetype }, acceptRanges: true, dotfiles: "allow" });
      }
      // Only in the bucket (e.g. after a restart): stream it from there.
      res.setHeader("Content-Type", meta.mimetype);
      res.setHeader("Accept-Ranges", "bytes");
      if (req.method === "HEAD") {
        res.setHeader("Content-Length", meta.size);
        return res.status(200).end();
      }
      let obj;
      try {
        obj = await s3.get(meta.bucket || "1", id, req.headers.range);
      } catch (err) {
        if (err.name === "NoSuchKey" || err.$metadata?.httpStatusCode === 404) {
          return res.status(410).send("This file is no longer on the server. Ask the sender to resend it.");
        }
        if (err.$metadata?.httpStatusCode === 416) return res.status(416).end();
        throw err;
      }
      if (obj.length != null) res.setHeader("Content-Length", obj.length);
      if (obj.contentRange) res.setHeader("Content-Range", obj.contentRange);
      res.status(obj.status);
      await pipeline(obj.body, res).catch(() => {});
    } catch (err) {
      console.error("GET /files/:id/download error:", err);
      if (!res.headersSent) res.status(500).send("Server error: " + err.message);
    }
  });

  // The recipient has the file: delete the server's copy.
  router.post("/:id/ack", signedIn, async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const id = req.params.id;
      if (!s3.enabled()) {
        await removeFile(id);
        return res.status(200).json({ deleted: true });
      }
      // Delivered: the bucket keeps it for the other person's other devices, the server's disk doesn't.
      const meta = await getMeta(id);
      if (meta && !meta.deliveredAt) {
        meta.deliveredAt = Date.now();
        await setMeta(id, meta);
      }
      if (meta && meta.stored) await fs.promises.rm(filePath(id), { force: true });
      res.status(200).json({ deleted: false, stored: !!(meta && meta.stored), keptUntil: meta ? (meta.createdAt || 0) + FILE_TTL_MS : null });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.delete("/:id", signedIn, async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      await removeFile(req.params.id);
      res.status(200).send("OK");
    } catch (err) {
      console.error("DELETE /files/:id error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  // ---- straight to the cloud (Matrix Files): the bytes never pass through this server ----
  // Returns { fileId, url, headers } to PUT the bytes to, or null when there's no bucket.
  router.startDirect = async (size) => {
    if (!s3.enabled()) return null;
    const id = crypto.randomBytes(16).toString("hex"), bucket = bucketsByRoom()[0].name;
    await setMeta(id, { filename: "piece", mimetype: "application/octet-stream", size, createdAt: Date.now(), complete: false, direct: true, bucket });
    return { fileId: id, ...s3.pass(bucket, id, "PUT") };
  };
  // Is this file here, whole and [size] bytes? Checks the bucket itself for direct uploads.
  router.confirm = async (id, size) => {
    const meta = ID_RE.test(String(id)) ? await getMeta(id) : null;
    if (!meta || meta.size !== size) return false;
    if (meta.complete) return true;
    if (!meta.direct || (await s3.size(meta.bucket, id)) !== size) return false;
    await setMeta(id, { ...meta, complete: true, stored: true });
    bucketUsed.set(meta.bucket, (bucketUsed.get(meta.bucket) || 0) + size);
    return true;
  };

  // How to fetch a stored file straight from the bucket: { url, headers }, or {} to use /download.
  router.get("/:id/direct", async (req, res) => {
    try {
      const { id } = req.params, meta = ID_RE.test(id) ? await getMeta(id) : null;
      if (!meta || !meta.complete) return res.status(410).json({ error: "gone" });
      res.setHeader("Cache-Control", "no-store");
      res.json(meta.stored ? s3.pass(meta.bucket || "1", id, "GET") : {});
    } catch (err) { res.status(500).json({ error: "Server error" }); }
  });

  router.removeFile = removeFile;
  return router;
}

module.exports = { createFilesRouter, storageConfigured, diskInfo, MAX_FILE_BYTES, FILE_DIR };
