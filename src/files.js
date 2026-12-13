/**
 * File relay for Matrix Server — "send, deliver, forget".
 *
 * Files are NOT hosted long-term. The sender uploads a file to this
 * server's own disk, the recipient's app downloads it straight away, then
 * confirms (ack) and the server deletes its copy. After that the file only
 * exists on the two phones. Nothing is stored in Neon or any cloud bucket;
 * the database only holds a tiny metadata row while the file is in transit.
 *
 * Uploads are sent in chunks (default 8 MB) so big files (2 GB) work
 * through proxies that limit request size, never sit in RAM, and can
 * resume after a dropped connection.
 *
 * Flow:
 *   1. POST /files/init              {filename, mimetype, size}
 *        -> {fileId, chunkSize, maxBytes}
 *   2. PUT  /files/:id/chunk?offset=N   raw bytes (≤ chunkSize)
 *        -> {received}   (repeat until received == size)
 *      GET  /files/:id/status        -> {received, size, complete}  (resume)
 *   3. POST /files/:id/complete      -> marks it ready for download
 *   4. GET  /files/:id/download      -> the bytes (supports Range)
 *   5. POST /files/:id/ack           -> recipient has it: server deletes it
 *      DELETE /files/:id             -> sender cancels / removes it
 *
 * A file nobody downloads is deleted after FILE_TTL_HOURS (default 7 days).
 * Files waiting on disk are lost if the server's disk is wiped (e.g. a
 * redeploy on a free host); the app then asks the sender to resend.
 */

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { Transform } = require("stream");
const { pipeline } = require("stream/promises");

const MAX_FILE_BYTES = Number(process.env.MAX_FILE_BYTES || 2 * 1024 * 1024 * 1024); // 2 GB
const CHUNK_BYTES = Number(process.env.FILE_CHUNK_BYTES || 8 * 1024 * 1024); // 8 MB
const FILE_TTL_MS = Number(process.env.FILE_TTL_HOURS || 24 * 7) * 3600 * 1000;
const INIT_LIMIT_PER_HOUR = Number(process.env.FILE_INIT_LIMIT_PER_HOUR || 60);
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

function createFilesRouter(pool) {
  const router = express.Router();
  const json = express.json({ limit: "10kb" });
  const uploading = new Set(); // one chunk upload at a time per file

  async function getMeta(id) {
    const r = await pool.query("SELECT value FROM kv_store WHERE key = $1", [metaKey(id)]);
    return r.rows.length ? JSON.parse(r.rows[0].value) : null;
  }
  async function setMeta(id, meta) {
    await pool.query(
      `INSERT INTO kv_store (key, value, updated_at) VALUES ($1, $2, now())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
      [metaKey(id), JSON.stringify(meta)]
    );
  }
  async function removeFile(id) {
    await fs.promises.rm(filePath(id), { force: true });
    await pool.query("DELETE FROM kv_store WHERE key = $1", [metaKey(id)]);
  }

  // Delete files nobody picked up, and disk files with no metadata.
  async function sweep() {
    try {
      const r = await pool.query("SELECT key, value FROM kv_store WHERE key LIKE 'filemeta:%'");
      const known = new Set();
      for (const row of r.rows) {
        const id = row.key.slice("filemeta:".length);
        let meta = null;
        try { meta = JSON.parse(row.value); } catch {}
        if (!meta || Date.now() - (meta.createdAt || 0) > FILE_TTL_MS) {
          await removeFile(id);
        } else {
          known.add(id);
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

  router.post("/init", json, initRateLimit, async (req, res) => {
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
      res.status(200).json({ fileId: id, chunkSize: CHUNK_BYTES, maxBytes: MAX_FILE_BYTES });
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
      res.status(200).json({ received: onDisk, size: meta.size, complete: !!meta.complete });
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

  router.post("/:id/complete", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      const id = req.params.id;
      const meta = await getMeta(id);
      const onDisk = sizeOnDisk(id);
      if (!meta || onDisk < 0) return res.status(410).json({ error: "gone" });
      if (onDisk !== meta.size) {
        return res.status(409).json({ error: "upload is not finished", received: onDisk, size: meta.size });
      }
      meta.complete = true;
      await setMeta(id, meta);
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
      if (!meta || !meta.complete || sizeOnDisk(req.params.id) < 0) return res.status(410).json({ error: "gone" });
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
      if (!meta || !meta.complete || sizeOnDisk(id) !== meta.size) {
        return res.status(410).send("This file is no longer on the server. Ask the sender to resend it.");
      }
      res.setHeader("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(meta.filename)}`);
      res.sendFile(filePath(id), { headers: { "Content-Type": meta.mimetype }, acceptRanges: true, dotfiles: "allow" });
    } catch (err) {
      console.error("GET /files/:id/download error:", err);
      if (!res.headersSent) res.status(500).send("Server error: " + err.message);
    }
  });

  // The recipient has the file: delete the server's copy.
  router.post("/:id/ack", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      await removeFile(req.params.id);
      res.status(200).json({ deleted: true });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.delete("/:id", async (req, res) => {
    if (!checkId(req, res)) return;
    try {
      await removeFile(req.params.id);
      res.status(200).send("OK");
    } catch (err) {
      console.error("DELETE /files/:id error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  return router;
}

module.exports = { createFilesRouter, storageConfigured, diskInfo, MAX_FILE_BYTES, FILE_DIR };
