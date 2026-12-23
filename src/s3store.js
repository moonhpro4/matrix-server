// Long-term file storage in S3-compatible buckets (Backblaze B2, R2, ...).
// Bucket 1 uses S3_ENDPOINT, S3_REGION, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY (and S3_LIMIT_GB).
// More buckets use the same names with S3_2_, S3_3_ ... in front.
const fs = require("fs");
const { S3Client, GetObjectCommand, PutObjectCommand, DeleteObjectCommand, HeadBucketCommand, HeadObjectCommand } = require("@aws-sdk/client-s3");
const { Upload } = require("@aws-sdk/lib-storage");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

const PREFIX = (process.env.S3_PREFIX || "files/").replace(/^\/+/, "");
const objectKey = (id) => PREFIX + id;

function readStore(name, envPrefix) {
  const env = (k) => process.env[envPrefix + k];
  if (!env("ENDPOINT") || !env("BUCKET") || !env("ACCESS_KEY_ID") || !env("SECRET_ACCESS_KEY")) return null;
  const endpoint = /^https?:\/\//.test(env("ENDPOINT")) ? env("ENDPOINT") : "https://" + env("ENDPOINT");
  // Some S3-compatible hosts (e.g. CloudShare) only take a single PUT per file and reject
  // the SDK's default checksum header. SINGLE_PUT and NO_CHECKSUM turn those behaviours off.
  const noChecksum = env("NO_CHECKSUM") === "true";
  const plain = { requestChecksumCalculation: "WHEN_REQUIRED", responseChecksumValidation: "WHEN_REQUIRED" };
  const connect = (extra) => new S3Client({
    endpoint,
    region: env("REGION") || "us-east-1",
    forcePathStyle: env("PATH_STYLE") !== "false",
    credentials: { accessKeyId: env("ACCESS_KEY_ID"), secretAccessKey: env("SECRET_ACCESS_KEY") },
    ...extra,
  });
  return {
    name,
    bucket: env("BUCKET"),
    limitBytes: Number(env("LIMIT_GB") || 10) * 1024 * 1024 * 1024,
    singlePut: env("SINGLE_PUT") === "true",
    singlePutMaxBytes: Number(env("SINGLE_PUT_MAX_MB") || 100) * 1024 * 1024,
    client: connect(noChecksum ? plain : {}),
    signer: connect(plain), // a link can't carry a checksum of bytes nobody has seen yet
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

// Short-lived links that let an app move one file straight to or from the bucket. A link works
// for that one file only and says nothing about the bucket's keys.
function link(storeName, id, write, seconds = 3600) {
  const s = byName(storeName);
  if (!s) throw new Error("no such bucket " + storeName);
  const what = { Bucket: s.bucket, Key: objectKey(id) };
  return getSignedUrl(s.signer, write ? new PutObjectCommand(what) : new GetObjectCommand(what), { expiresIn: seconds });
}
// The size of a stored file, or null if it isn't there.
async function size(storeName, id) {
  const s = byName(storeName);
  if (!s) return null;
  try { return Number((await s.client.send(new HeadObjectCommand({ Bucket: s.bucket, Key: objectKey(id) }))).ContentLength); }
  catch (err) { if (err.name === "NotFound" || err.$metadata?.httpStatusCode === 404) return null; throw err; }
}

module.exports = { link, size, enabled, check, put, get, remove, stores };
