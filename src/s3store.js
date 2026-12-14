// Long-term file storage in any S3-compatible bucket (Backblaze B2, R2, ...).
// Turned on by setting S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY.
const fs = require("fs");
const { S3Client, GetObjectCommand, DeleteObjectCommand, HeadBucketCommand } = require("@aws-sdk/client-s3");
const { Upload } = require("@aws-sdk/lib-storage");

const BUCKET = process.env.S3_BUCKET || "";
const PREFIX = (process.env.S3_PREFIX || "files/").replace(/^\/+/, "");

let client = null;
if (process.env.S3_ENDPOINT && BUCKET && process.env.S3_ACCESS_KEY_ID && process.env.S3_SECRET_ACCESS_KEY) {
  const endpoint = /^https?:\/\//.test(process.env.S3_ENDPOINT) ? process.env.S3_ENDPOINT : "https://" + process.env.S3_ENDPOINT;
  client = new S3Client({
    endpoint,
    region: process.env.S3_REGION || "us-east-1",
    forcePathStyle: process.env.S3_PATH_STYLE !== "false",
    credentials: {
      accessKeyId: process.env.S3_ACCESS_KEY_ID,
      secretAccessKey: process.env.S3_SECRET_ACCESS_KEY,
    },
  });
}

const objectKey = (id) => PREFIX + id;

function enabled() {
  return client !== null;
}

async function check() {
  if (!client) return { ok: false, error: "not configured" };
  try {
    await client.send(new HeadBucketCommand({ Bucket: BUCKET }));
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.name || err.message };
  }
}

// Streams a file from disk into the bucket (in parts, so big files never sit in memory).
async function put(id, path, mimetype) {
  const upload = new Upload({
    client,
    params: { Bucket: BUCKET, Key: objectKey(id), Body: fs.createReadStream(path), ContentType: mimetype },
    queueSize: 4,
    partSize: 16 * 1024 * 1024,
  });
  await upload.done();
}

// Returns { body (Node stream), status, headers } for a download, passing a Range through.
async function get(id, range) {
  const out = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: objectKey(id), Range: range || undefined }));
  return {
    body: out.Body,
    status: range && out.ContentRange ? 206 : 200,
    length: out.ContentLength,
    contentRange: out.ContentRange,
  };
}

async function remove(id) {
  await client.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: objectKey(id) }));
}

module.exports = { enabled, check, put, get, remove };
