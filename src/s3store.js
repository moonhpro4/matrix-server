// Long-term file storage in S3-compatible buckets (Backblaze B2, R2, ...).
// Bucket 1 uses S3_ENDPOINT, S3_REGION, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY (and S3_LIMIT_GB).
// More buckets use the same names with S3_2_, S3_3_ ... in front.
const fs = require("fs");
const { S3Client, GetObjectCommand, PutObjectCommand, DeleteObjectCommand, HeadBucketCommand, HeadObjectCommand } = require("@aws-sdk/client-s3");
const { Upload } = require("@aws-sdk/lib-storage");
const crypto = require("crypto");

const PREFIX = (process.env.S3_PREFIX || "files/").replace(/^\/+/, "");
const objectKey = (id) => PREFIX + id;

function readStore(name, envPrefix) {
  const env = (k) => process.env[envPrefix + k];
  if (!env("ENDPOINT") || !env("BUCKET") || !env("ACCESS_KEY_ID") || !env("SECRET_ACCESS_KEY")) return null;
  const endpoint = /^https?:\/\//.test(env("ENDPOINT")) ? env("ENDPOINT") : "https://" + env("ENDPOINT");
  // Some S3-compatible hosts (e.g. CloudShare) only take a single PUT per file and reject
  // the SDK's default checksum header. SINGLE_PUT and NO_CHECKSUM turn those behaviours off.
  const noChecksum = env("NO_CHECKSUM") === "true";
  return {
    name,
    bucket: env("BUCKET"),
    limitBytes: Number(env("LIMIT_GB") || 10) * 1024 * 1024 * 1024,
    singlePut: env("SINGLE_PUT") === "true",
    singlePutMaxBytes: Number(env("SINGLE_PUT_MAX_MB") || 100) * 1024 * 1024,
    endpoint,
    region: env("REGION") || "us-east-1",
    pathStyle: env("PATH_STYLE") !== "false",
    keyId: env("ACCESS_KEY_ID"),
    secret: env("SECRET_ACCESS_KEY"),
    client: new S3Client({
      endpoint,
      region: env("REGION") || "us-east-1",
      forcePathStyle: env("PATH_STYLE") !== "false",
      credentials: { accessKeyId: env("ACCESS_KEY_ID"), secretAccessKey: env("SECRET_ACCESS_KEY") },
      ...(noChecksum ? { requestChecksumCalculation: "WHEN_REQUIRED", responseChecksumValidation: "WHEN_REQUIRED" } : {}),
    }),
  };
}

const stores = [];
for (let i = 1; i <= 9; i++) {
  const s = readStore(String(i), i === 1 ? "S3_" : `S3_${i}_`);
  if (s) stores.push(s);
}
const byName = (name) => stores.find((s) => s.name === String(name || "1")) || null;

function enabled() {
  return stores.length > 0;
}

async function check() {
  const out = [];
  for (const s of stores) {
    try {
      await s.client.send(new HeadBucketCommand({ Bucket: s.bucket }));
      out.push(`bucket ${s.name}: connected`);
    } catch (err) {
      out.push(`bucket ${s.name}: error ${err.name || err.message}`);
    }
  }
  return out.join(", ");
}

// Streams a file from disk into one bucket (in parts, so big files never sit in memory).
async function put(storeName, id, path, mimetype) {
  const s = byName(storeName);
  if (!s) throw new Error("no such bucket " + storeName);
  // Single-PUT buckets (no multipart): send the whole file in one request. Too-big files
  // are refused here so the caller falls back to a multipart bucket (e.g. Backblaze).
  if (s.singlePut) {
    const size = fs.statSync(path).size;
    if (size > s.singlePutMaxBytes) throw Object.assign(new Error("file too big for single-PUT bucket"), { name: "TooBigForSinglePut" });
    const Body = await fs.promises.readFile(path);
    await s.client.send(new PutObjectCommand({ Bucket: s.bucket, Key: objectKey(id), Body, ContentType: mimetype }));
    return;
  }
  const upload = new Upload({
    client: s.client,
    params: { Bucket: s.bucket, Key: objectKey(id), Body: fs.createReadStream(path), ContentType: mimetype },
    queueSize: 4,
    partSize: 16 * 1024 * 1024,
  });
  await upload.done();
}

// Returns { body (Node stream), status, length, contentRange }, passing a Range through.
async function get(storeName, id, range) {
  const s = byName(storeName);
  if (!s) throw Object.assign(new Error("bucket not configured"), { name: "NoSuchKey" });
  const out = await s.client.send(new GetObjectCommand({ Bucket: s.bucket, Key: objectKey(id), Range: range || undefined }));
  return {
    body: out.Body,
    status: range && out.ContentRange ? 206 : 200,
    length: out.ContentLength,
    contentRange: out.ContentRange,
  };
}

async function remove(storeName, id) {
  const s = byName(storeName);
  if (!s) return;
  await s.client.send(new DeleteObjectCommand({ Bucket: s.bucket, Key: objectKey(id) }));
}

// Lets an app move one file straight to or from the bucket: { url, headers } for a single PUT or
// GET. The signature covers that one file and stops working after about 15 minutes; the bucket's
// secret never leaves this server. (In headers, because CloudShare refuses signed links.)
function pass(storeName, id, method) {
  const s = byName(storeName);
  if (!s) throw new Error("no such bucket " + storeName);
  const base = new URL(s.endpoint);
  if (!s.pathStyle) base.hostname = s.bucket + "." + base.hostname;
  const path = base.pathname.replace(/\/+$/, "") + (s.pathStyle ? "/" + s.bucket : "") + "/" + objectKey(id);
  const time = new Date().toISOString().replace(/[-:]|\.\d+/g, ""), day = time.slice(0, 8);
  const headers = { "x-amz-content-sha256": "UNSIGNED-PAYLOAD", "x-amz-date": time };
  const signed = "host;x-amz-content-sha256;x-amz-date";
  const request = [method, path, "", `host:${base.host}`, `x-amz-content-sha256:UNSIGNED-PAYLOAD`, `x-amz-date:${time}`, "", signed, "UNSIGNED-PAYLOAD"].join("\n");
  const scope = `${day}/${s.region}/s3/aws4_request`;
  const text = ["AWS4-HMAC-SHA256", time, scope, crypto.createHash("sha256").update(request).digest("hex")].join("\n");
  const key = [day, s.region, "s3", "aws4_request"].reduce((k, part) => crypto.createHmac("sha256", k).update(part).digest(), "AWS4" + s.secret);
  headers.Authorization = `AWS4-HMAC-SHA256 Credential=${s.keyId}/${scope}, SignedHeaders=${signed}, Signature=${crypto.createHmac("sha256", key).update(text).digest("hex")}`;
  return { url: base.origin + path, headers };
}
// The size of a stored file, or null if it isn't there.
async function size(storeName, id) {
  const s = byName(storeName);
  if (!s) return null;
  try { return Number((await s.client.send(new HeadObjectCommand({ Bucket: s.bucket, Key: objectKey(id) }))).ContentLength); }
  catch (err) { if (err.name === "NotFound" || err.$metadata?.httpStatusCode === 404) return null; throw err; }
}

module.exports = { pass, size, enabled, check, put, get, remove, stores };
