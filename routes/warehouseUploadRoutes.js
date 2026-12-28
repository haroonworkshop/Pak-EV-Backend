import express from "express";
import crypto from "crypto";
import { getSupabase, publicStorageUrl } from "../config/supabase.js";
import { rateLimit } from "../middleware/rateLimit.js";
import { asString } from "../utils/validate.js";

// Phone uploads for the warehouse app (warehouse/088, 091, 094; client/092). The
// warehouse screen shows a QR code holding a single-use token; the phone opens
// /warehouse_Uploads on the website, which talks to these routes. Holding a
// fresh token IS the permission (it is 64 random hex characters and lasts 30
// minutes), so there is no customer sign-in here.
//
// Files never pass through this server: it hands out a signed upload URL for
// an exact path in the code's folder, the phone uploads straight to Supabase
// Storage, then tells us the path and we record it once the file is there.

const router = express.Router();

const TOKEN = /^[0-9a-f]{64}$/;

const VIDEO_TYPES = { "video/mp4": "mp4", "video/quicktime": "mov" };
const PHOTO_TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };

const VIDEO_PREVIEW_SECONDS = 15 * 60;

const errorPayload = (error) =>
  process.env.NODE_ENV === "production" ? "Internal Server Error" : error.message;

const limiter = rateLimit({
  name: "warehouse-uploads",
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: "Too many requests. Please try again in a few minutes."
});

/** Raised by our SQL functions with a message meant for the person. */
class UserError extends Error {}

const rpc = async (name, args) => {
  const { data, error } = await getSupabase().rpc(name, args);
  if (error) {
    if (error.code === "P0001") throw new UserError(error.message);
    throw new Error(`${name}: ${error.message}`);
  }
  return data;
};

/**
 * What a token is for. `kind` ("video" / "photo" / "refund") comes from the QR
 * text when the page knew it; otherwise each is tried.
 */
const LOOKUPS = { video: "video_upload_lookup", photo: "photo_upload_lookup", refund: "refund_proof_lookup" };
const KINDS = Object.keys(LOOKUPS);

const lookup = async (token, kind) => {
  for (const k of kind ? [kind] : KINDS) {
    const found = await rpc(LOOKUPS[k], { p_code: token });
    if (found) return { kind: k, ...found };
  }
  return null;
};

const fileName = (path) => path.slice(path.lastIndexOf("/") + 1);

/** Paths we hand out: <folder><uuid>.<ext>. */
const isIssuedPath = (path, folder, extensions) => {
  if (typeof path !== "string" || !path.startsWith(folder)) return false;
  const match = /^([0-9a-f-]{36})\.([a-z0-9]+)$/.exec(path.slice(folder.length));
  return Boolean(match) && extensions.includes(match[2]);
};

/** The phone says it uploaded `path`; make sure the file really is there. */
const fileExists = async (bucket, path) => {
  const folder = path.slice(0, path.lastIndexOf("/"));
  const name = fileName(path);
  const { data, error } = await getSupabase().storage.from(bucket).list(folder, { search: name, limit: 5 });
  if (error) throw new Error(`Storage list: ${error.message}`);
  return (data || []).some((f) => f.name === name);
};

const removeFiles = async (bucket, paths) => {
  const list = paths.filter(Boolean);
  if (list.length === 0) return;
  const { error } = await getSupabase().storage.from(bucket).remove(list);
  if (error) console.error(`Failed to remove replaced upload from ${bucket}:`, error.message);
};

const videoPreview = async (info) => {
  if (!info.video_path) return null;
  const { data, error } = await getSupabase().storage
    .from(info.bucket)
    .createSignedUrl(info.video_path, VIDEO_PREVIEW_SECONDS);
  if (error) {
    console.error("Signing the uploaded video failed:", error.message);
    return { path: info.video_path, url: null };
  }
  return { path: info.video_path, url: data.signedUrl };
};

/** What the phone page shows. */
const describe = async (info) => {
  if (info.kind === "video") {
    return {
      kind: "video",
      trackingId: info.tracking_id,
      department: info.department,
      status: info.status,
      expiresAt: info.expires_at,
      video: await videoPreview(info)
    };
  }
  // The refund screenshot is private and the phone has just sent it, so the
  // page is only told that it arrived.
  if (info.kind === "refund") {
    return { kind: "refund", trackingId: info.tracking_id, status: info.status, expiresAt: info.expires_at };
  }
  return {
    kind: "photo",
    productName: info.product_name || null,
    status: info.status,
    expiresAt: info.expires_at,
    maxPhotos: info.max_photos,
    remaining: info.remaining,
    mainPath: info.main_path || null,
    photos: (info.photo_paths || []).map((path) => ({ path, url: publicStorageUrl(info.bucket, path) }))
  };
};

// Every route: a well formed token that is still known.
router.use("/:token", limiter, async (req, res, next) => {
  try {
    const token = asString(req.params.token).toLowerCase();
    if (!TOKEN.test(token)) return res.status(404).json({ message: "This code is not valid. Scan the QR code on the warehouse screen again." });

    const kind = KINDS.includes(req.query.kind) ? req.query.kind : null;
    const info = await lookup(token, kind);
    if (!info) return res.status(404).json({ message: "This code is not valid any more. Ask for a new QR code on the warehouse screen." });

    req.uploadToken = token;
    req.upload = info;
    next();
  } catch (error) {
    res.status(500).json({ message: "Failed to read this code", error: errorPayload(error) });
  }
});

const handle = (message, fn) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (error) {
    if (error instanceof UserError) return res.status(400).json({ message: error.message });
    res.status(500).json({ message, error: errorPayload(error) });
  }
};

const refreshed = async (req) => describe(await lookup(req.uploadToken, req.upload.kind));

const PURPOSE = { video: "a counting video", photo: "product photos", refund: "a refund screenshot" };

const needKind = (req, res, kind) => {
  if (req.upload.kind === kind) return true;
  res.status(400).json({ message: `This code is for ${PURPOSE[req.upload.kind]}, not ${PURPOSE[kind]}.` });
  return false;
};

// GET /api/warehouse-uploads/:token[?kind=video|photo|refund]
router.get("/:token", handle("Failed to read this code", async (req, res) => {
  res.json(await describe(req.upload));
}));

// POST /api/warehouse-uploads/:token/upload-url  { contentType, replacing? }
//   -> { path, signedUrl }  PUT the file to signedUrl, then report the path.
router.post("/:token/upload-url", handle("Failed to start the upload", async (req, res) => {
  const info = req.upload;
  const contentType = asString(req.body?.contentType).toLowerCase();
  const types = info.kind === "video" ? VIDEO_TYPES : PHOTO_TYPES;
  const extension = types[contentType];
  if (!extension) {
    return res.status(400).json({
      message: info.kind === "video"
        ? "Record or choose an MP4 or MOV video."
        : "Only JPEG, PNG or WebP pictures can be uploaded."
    });
  }

  if (info.status === "expired") return res.status(400).json({ message: "This code has expired. Ask for a new QR code on the warehouse screen." });
  if (info.status === "closed") {
    return res.status(400).json({
      message: info.kind === "video"
        ? "The warehouse screen has closed this code, so the video can no longer be changed here."
        : info.kind === "refund"
          ? "The warehouse screen has closed this code."
          : "The product form has been closed, so it takes no more photos."
    });
  }
  if (info.kind === "refund" && info.status === "uploaded") {
    return res.status(400).json({ message: "The warehouse screen already has this screenshot." });
  }
  if (info.status === "done") return res.status(400).json({ message: "This order has moved on, so its video can no longer be changed." });
  if (info.kind === "photo" && !req.body?.replacing && info.remaining < 1) {
    return res.status(400).json({ message: `This code already has all ${info.max_photos} photos it can take. Remove or replace one instead.` });
  }

  const path = `${info.folder}${crypto.randomUUID()}.${extension}`;
  const { data, error } = await getSupabase().storage.from(info.bucket).createSignedUploadUrl(path);
  if (error) throw new Error(`Signed upload URL: ${error.message}`);
  res.json({ path, signedUrl: data.signedUrl });
}));

/** The phone finished uploading `path`: check it is ours and really there. */
const uploadedPath = async (req, res, value) => {
  const info = req.upload;
  const path = asString(value);
  const extensions = Object.values(info.kind === "video" ? VIDEO_TYPES : PHOTO_TYPES);
  if (!isIssuedPath(path, info.folder, extensions)) {
    res.status(400).json({ message: "Unknown upload. Please try again." });
    return null;
  }
  if (!(await fileExists(info.bucket, path))) {
    res.status(400).json({ message: "The upload did not finish. Please try again." });
    return null;
  }
  return path;
};

// POST /api/warehouse-uploads/:token/video  { path }  -> sets or replaces the video
router.post("/:token/video", handle("Failed to save the video", async (req, res) => {
  if (!needKind(req, res, "video")) return;
  const path = await uploadedPath(req, res, req.body?.path);
  if (!path) return;

  const result = await rpc("video_upload_complete", { p_code: req.uploadToken, p_path: path });
  await removeFiles(req.upload.bucket, [result?.replaced_path]);
  res.json(await refreshed(req));
}));

// POST /api/warehouse-uploads/:token/refund-proof  { path }  -> the refund's screenshot
router.post("/:token/refund-proof", handle("Failed to save the screenshot", async (req, res) => {
  if (!needKind(req, res, "refund")) return;
  const path = await uploadedPath(req, res, req.body?.path);
  if (!path) return;

  await rpc("refund_proof_complete", { p_code: req.uploadToken, p_path: path });
  res.json(await refreshed(req));
}));

// POST /api/warehouse-uploads/:token/photos  { path }  -> adds a photo
router.post("/:token/photos", handle("Failed to save the photo", async (req, res) => {
  if (!needKind(req, res, "photo")) return;
  const path = await uploadedPath(req, res, req.body?.path);
  if (!path) return;

  await rpc("photo_upload_add", { p_code: req.uploadToken, p_path: path });
  res.json(await refreshed(req));
}));

// POST /api/warehouse-uploads/:token/photos/replace  { oldPath, newPath }
router.post("/:token/photos/replace", handle("Failed to replace the photo", async (req, res) => {
  if (!needKind(req, res, "photo")) return;
  const newPath = await uploadedPath(req, res, req.body?.newPath);
  if (!newPath) return;

  const result = await rpc("photo_upload_replace", {
    p_code: req.uploadToken,
    p_old_path: asString(req.body?.oldPath),
    p_new_path: newPath
  });
  await removeFiles(req.upload.bucket, [result?.replaced_path]);
  res.json(await refreshed(req));
}));

// POST /api/warehouse-uploads/:token/photos/remove  { path }
router.post("/:token/photos/remove", handle("Failed to remove the photo", async (req, res) => {
  if (!needKind(req, res, "photo")) return;
  const result = await rpc("photo_upload_remove", { p_code: req.uploadToken, p_path: asString(req.body?.path) });
  await removeFiles(req.upload.bucket, [result?.removed_path]);
  res.json(await refreshed(req));
}));

// PUT /api/warehouse-uploads/:token/photos/main  { path }
router.put("/:token/photos/main", handle("Failed to set the main photo", async (req, res) => {
  if (!needKind(req, res, "photo")) return;
  await rpc("photo_upload_set_main", { p_code: req.uploadToken, p_path: asString(req.body?.path) });
  res.json(await refreshed(req));
}));

export default router;
