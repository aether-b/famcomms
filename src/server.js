import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import bcrypt from "bcryptjs";
import connectPgSimple from "connect-pg-simple";
import express from "express";
import { rateLimit } from "express-rate-limit";
import session from "express-session";
import helmet from "helmet";
import multer from "multer";
import sharp from "sharp";
import { Server } from "socket.io";
import { config } from "./config.js";
import { initializeDatabase, pool, publicUser } from "./db.js";
import {
  notifyRoomCreated, sendFamilyDigest, sendInvitation, sendPasswordReset, sendRegistrationVerification
} from "./email.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uploadsDirectory = path.join(__dirname, "..", "uploads");
const { version } = JSON.parse(await fs.readFile(path.join(__dirname, "..", "package.json"), "utf8"));
const buildCommit = process.env.BUILD_COMMIT?.trim() || null;
if (buildCommit && !/^[0-9a-f]{7,64}$/i.test(buildCommit)) {
  throw new Error("BUILD_COMMIT must be a Git commit hash.");
}
const PgSession = connectPgSimple(session);
const app = express();
const server = http.createServer(app);

if (config.trustProxy) app.set("trust proxy", 1);

const sessionMiddleware = session({
  store: new PgSession({ pool, tableName: "sessions", createTableIfMissing: true }),
  name: "familycomms.sid",
  secret: config.sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: config.cookieSecure,
    maxAge: 24 * 60 * 60 * 1000
  }
});

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      upgradeInsecureRequests: null
    }
  }
}));
app.use(express.json({ limit: "32kb" }));
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "..", "public")));
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, callback) => {
    const allowed = ["image/jpeg", "image/png", "image/webp", "image/gif"];
    callback(allowed.includes(file.mimetype) ? null : new Error("Only JPEG, PNG, WebP, or GIF images are allowed."), allowed.includes(file.mimetype));
  }
});

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-8" });
const familyCodeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  message: { error: "Too many family code attempts. Please try again later." }
});
const passwordResetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  message: { error: "Too many password reset requests. Please try again later." }
});
const registrationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120,
  standardHeaders: "draft-8",
  message: { error: "Too many registration attempts. Please try again later." }
});
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 180, standardHeaders: "draft-8" });
app.use("/api", apiLimiter);

function getIp(req) {
  return normalizeIp(req.ip);
}

async function sessionUser(session) {
  if (session.familyCode) {
    const expires = new Date(session.familyCodeExpiresAt).getTime();
    if (!session.guestId || !session.guestName || !session.familyId ||
        !Number.isFinite(expires) || expires <= Date.now()) return null;
    const family = await pool.query("SELECT id, name FROM families WHERE id = $1", [session.familyId]);
    if (!family.rowCount) return null;
    return {
      id: null, guest_id: session.guestId, email: null, display_name: session.guestName,
      is_admin: false, is_super_admin: false, is_active: true,
      family_id: family.rows[0].id, family_name: family.rows[0].name, avatar_url: null
    };
  }
  if (!session.userId) return null;
  const result = await pool.query(
    `SELECT u.id, u.email, u.display_name, (m.is_admin OR u.is_super_admin) AS is_admin,
            u.is_super_admin, u.is_active, m.family_id, u.avatar_url, f.name AS family_name
     FROM users u
     JOIN family_memberships m ON m.user_id = u.id AND m.family_id = COALESCE($2::bigint, u.family_id)
     JOIN families f ON f.id = m.family_id
     WHERE u.id = $1`,
    [session.userId, session.familyId ?? null]
  );
  return result.rows[0];
}

async function requireUser(req, res, next) {
  try {
    if (!req.session.userId && !req.session.guestId) return res.status(401).json({ error: "Please sign in." });
    const user = await sessionUser(req.session);
    if (!user?.is_active) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: "Your session has expired or is no longer valid." });
    }
    req.currentUser = req.session.familyCode
      ? { ...user, is_admin: false, is_super_admin: false }
      : user;
    req.session.familyId = String(user.family_id);
    req.session.isAdmin = req.currentUser.is_admin;
    req.session.isSuperAdmin = req.currentUser.is_super_admin;
    next();
  } catch (error) {
    next(error);
  }
}

function requireAdmin(req, res, next) {
  if (!req.currentUser.is_admin) return res.status(403).json({ error: "Administrator access is required." });
  next();
}

function requirePlatformAdmin(req, res, next) {
  if (!req.currentUser.is_super_admin) {
    return res.status(403).json({ error: "Platform administrator access is required." });
  }
  next();
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

async function audit(req, action, details = {}, userId = req.session.userId ?? null) {
  await pool.query(
    `INSERT INTO audit_logs (user_id, family_id, action, ip_address, details)
     VALUES ($1, COALESCE($5, (SELECT family_id FROM users WHERE id = $1)), $2, $3, $4)`,
    [userId, action, getIp(req), details, details.familyId ?? req.currentUser?.family_id ?? req.session.familyId ?? null]
  );
}

let uploadCleanupRunning = false;
async function cleanupDeletedUploads() {
  if (uploadCleanupRunning) return;
  uploadCleanupRunning = true;
  try {
    const pending = await pool.query("SELECT file_name FROM upload_file_deletions ORDER BY created_at");
    for (const { file_name: fileName } of pending.rows) {
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.webp$/i.test(fileName)) {
        console.error("Refusing to delete an invalid queued upload filename:", fileName);
        continue;
      }
      const retained = await pool.query("SELECT 1 FROM uploads WHERE file_name = $1", [fileName]);
      if (retained.rowCount) {
        await pool.query("DELETE FROM upload_file_deletions WHERE file_name = $1", [fileName]);
        continue;
      }
      try {
        await fs.unlink(path.join(uploadsDirectory, fileName));
      } catch (error) {
        if (error.code !== "ENOENT") {
          console.error("Unable to delete queued upload:", fileName, error);
          continue;
        }
      }
      await pool.query("DELETE FROM upload_file_deletions WHERE file_name = $1", [fileName]);
    }
  } finally {
    uploadCleanupRunning = false;
  }
}

async function saveImageUpload(req, kind, input) {
  const id = crypto.randomUUID();
  const fileName = `${id}.webp`;
  const filePath = path.join(uploadsDirectory, fileName);
  const dimensions = kind === "avatar" ? { width: 256, height: 256 } : { width: 1280, height: 960 };
  let output;
  try {
    output = await sharp(input.buffer, { animated: true, limitInputPixels: 40_000_000 })
      .rotate()
      .resize({ ...dimensions, fit: "inside", withoutEnlargement: true })
      .webp({ quality: 82 })
      .toBuffer();
  } catch {
    throw new Error("The uploaded file is not a valid supported image.");
  }
  await fs.writeFile(filePath, output, { flag: "wx" });
  try {
    await pool.query(
      `INSERT INTO uploads (id, user_id, family_id, kind, file_name)
       VALUES ($1, $2, $3, $4, $5)`,
      [id, req.currentUser.id, req.currentUser.family_id, kind, fileName]
    );
  } catch (error) {
    await fs.rm(filePath, { force: true });
    throw error;
  }
  return { id, url: `/api/uploads/${id}` };
}

app.post("/api/profile/avatar", requireUser, (req, res, next) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Temporary sessions cannot update a profile." });
  next();
}, upload.single("image"), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Choose an image to upload." });
  const uploaded = await saveImageUpload(req, "avatar", req.file);
  await pool.query(
    "UPDATE users SET avatar_url = $1 WHERE id = $2",
    [uploaded.url, req.currentUser.id]
  );
  await audit(req, "avatar_updated", { uploadId: uploaded.id });
  res.status(201).json({ avatarUrl: uploaded.url });
}));

const availableThemes = new Set(["green", "dark", "blue", "purple", "warm"]);

app.get("/api/profile/theme", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Temporary sessions do not have a saved theme." });
  const result = await pool.query("SELECT theme FROM users WHERE id = $1", [req.currentUser.id]);
  if (result.rowCount === 0) return res.status(404).json({ error: "User not found." });
  res.json({ theme: result.rows[0].theme });
}));

app.put("/api/profile/theme", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Temporary sessions cannot update a theme." });
  const theme = req.body?.theme;
  if (typeof theme !== "string" || !availableThemes.has(theme)) {
    return res.status(400).json({ error: "Choose a supported theme." });
  }
  const result = await pool.query("UPDATE users SET theme = $1 WHERE id = $2 RETURNING theme", [theme, req.currentUser.id]);
  if (result.rowCount === 0) return res.status(404).json({ error: "User not found." });
  res.json({ theme: result.rows[0].theme });
}));

app.post("/api/rooms/:roomId/uploads", requireUser, (req, res, next) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Temporary sessions cannot upload images." });
  next();
}, upload.single("image"), asyncRoute(async (req, res) => {
  const roomId = String(req.params.roomId);
  if (!/^\d+$/.test(roomId) || !req.file) {
    return res.status(400).json({ error: "Choose a room and an image to upload." });
  }
  const room = await pool.query(
    "SELECT id, name FROM rooms WHERE id = $1 AND family_id = $2",
    [roomId, req.currentUser.family_id]
  );
  if (room.rowCount === 0) return res.status(404).json({ error: "Chatroom not found." });
  if (room.rows[0].name === "Sala") {
    return res.status(403).json({ error: "Sala accepts text messages only." });
  }
  const uploaded = await saveImageUpload(req, "message", req.file);
  res.status(201).json(uploaded);
}));

app.get("/api/uploads/:uploadId", requireUser, asyncRoute(async (req, res) => {
  const uploadId = String(req.params.uploadId);
  if (!/^[0-9a-f-]{36}$/i.test(uploadId)) return res.status(404).json({ error: "Image not found." });
  const result = await pool.query(
    `SELECT file_name FROM uploads
     WHERE id = $1 AND ($3 = FALSE OR kind = 'avatar') AND (family_id = $2 OR
       (kind = 'avatar' AND EXISTS (
         SELECT 1 FROM family_memberships m WHERE m.user_id = uploads.user_id AND m.family_id = $2
       )) OR (kind = 'message' AND EXISTS (
         SELECT 1 FROM messages m JOIN rooms r ON r.id = m.room_id
         WHERE r.family_id = $2 AND m.image_url = '/api/uploads/' || uploads.id::text
       )))`,
    [uploadId, req.currentUser.family_id, Boolean(req.session.familyCode)]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "Image not found." });
  res.type("webp").sendFile(path.join(uploadsDirectory, result.rows[0].file_name));
}));

app.get("/api/session", asyncRoute(async (req, res) => {
  if (!req.session.userId && !req.session.guestId) return res.json({ user: null });
  const row = await sessionUser(req.session);
  if (!row?.is_active) {
    req.session.destroy(() => {});
    return res.json({ user: null });
  }
  const user = publicUser(row);
  if (req.session.familyCode) {
    user.isAdmin = false;
    user.isSuperAdmin = false;
    user.isFamilyCode = true;
    user.familyCodeExpiresAt = req.session.familyCodeExpiresAt;
  }
  res.json({ user });
}));

app.get("/api/version", (_req, res) => res.json({ version, commit: buildCommit }));

app.get("/api/families", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.json({ families: [{ id: String(req.currentUser.family_id), name: req.currentUser.family_name }] });
  }
  const result = await pool.query(
    `SELECT f.id, f.name FROM family_memberships m
     JOIN families f ON f.id = m.family_id WHERE m.user_id = $1 ORDER BY f.name, f.id`,
    [req.currentUser.id]
  );
  res.json({ families: result.rows.map((row) => ({ id: String(row.id), name: row.name })) });
}));

app.post("/api/session/family", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Temporary sessions cannot switch families." });
  const familyId = String(req.body.familyId ?? "");
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Invalid family." });
  const user = await sessionUser({ userId: req.session.userId, familyId });
  if (!user?.is_active) return res.status(404).json({ error: "Family membership not found." });
  req.session.familyId = familyId;
  req.session.isAdmin = user.is_admin;
  req.session.isSuperAdmin = user.is_super_admin;
  await new Promise((resolve, reject) => req.session.save((error) => error ? reject(error) : resolve()));
  for (const socket of io.sockets.sockets.values()) {
    if (socket.request.sessionID === req.sessionID) socket.disconnect(true);
  }
  await audit(req, "family_switched", { familyId });
  res.json({ user: publicUser(user) });
}));

app.post("/api/login", loginLimiter, asyncRoute(async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  const password = String(req.body.password ?? "");
  const result = await pool.query(
    `SELECT u.id, u.email, u.display_name, u.password_hash, (m.is_admin OR u.is_super_admin) AS is_admin,
            u.is_super_admin, u.is_active, m.family_id, u.avatar_url, f.name AS family_name
     FROM users u JOIN family_memberships m ON m.user_id = u.id AND m.family_id = u.family_id
     JOIN families f ON f.id = m.family_id WHERE u.email = $1`,
    [email]
  );
  const user = result.rows[0];
  const passwordMatches = user?.password_hash
    ? await bcrypt.compare(password, user.password_hash)
    : await bcrypt.compare(password, "$2b$12$C6UzMDM.H6dfI/f/IKcEe.8QH5yQ2p1qP3Yf6b8R9k0q0QH0q9m2");
  if (!user || !user.is_active || !passwordMatches) {
    await audit(req, "login_failed", { email }, user?.id ?? null);
    return res.status(401).json({ error: "Invalid email or password." });
  }
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ error: "Unable to create a session." });
    req.session.userId = String(user.id);
    req.session.isAdmin = user.is_admin;
    req.session.isSuperAdmin = user.is_super_admin;
    req.session.familyId = String(user.family_id);
    req.session.save(async (saveError) => {
      if (saveError) return res.status(500).json({ error: "Unable to create a session." });
      await audit(req, "login_succeeded", { email }, user.id);
      res.json({ user: publicUser(user) });
    });
  });
}));

async function findFamilyByNameAndCode(familyName, code) {
  const normalizedName = familyName.trim().toLocaleLowerCase();
  const normalizedCode = code.trim().toLocaleLowerCase();
  if (!normalizedName) return null;
  const result = await pool.query(
    `SELECT id, name, code_hash FROM families
     WHERE lower(name) = $1 AND code_hash IS NOT NULL`,
    [normalizedName]
  );
  const matches = [];
  for (const family of result.rows) {
    if (
      await bcrypt.compare(normalizedCode, family.code_hash) ||
      (normalizedCode !== code && await bcrypt.compare(code, family.code_hash))
    ) matches.push(family);
  }
  return matches.length === 1 ? matches[0] : null;
}

app.post("/api/family-code/login", familyCodeLimiter, asyncRoute(async (req, res) => {
  const code = String(req.body.code ?? "").trim().toLocaleLowerCase();
  const familyName = String(req.body.familyName ?? "").trim();
  const guestName = String(req.body.guestName ?? "").trim();
  if (code.trim().length < 12 || code.trim().length > 256) {
    return res.status(400).json({ error: "Family code must contain at least 12 characters." });
  }
  if (guestName.length < 2 || guestName.length > 80 || /[\u0000-\u001f\u007f-\u009f]/.test(guestName)) {
    return res.status(400).json({ error: "Enter a temporary name containing 2 to 80 characters without control characters." });
  }
  const family = await findFamilyByNameAndCode(familyName, code);
  if (!family) {
    await new Promise((resolve) => setTimeout(resolve, 250));
    return res.status(401).json({ error: "Family and code do not match." });
  }
  const sala = await pool.query(
    `SELECT r.id, r.name, r.family_id
     FROM rooms r
     WHERE r.family_id = $1 AND r.name = 'Sala'`,
    [family.id]
  );
  if (sala.rowCount === 0) {
    return res.status(409).json({ error: "This family does not have an active Sala room yet." });
  }
  const guestId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  await new Promise((resolve, reject) => req.session.regenerate((error) => error ? reject(error) : resolve()));
  req.session.cookie.maxAge = 2 * 60 * 60 * 1000;
  req.session.guestId = guestId;
  req.session.guestName = guestName;
  req.session.familyId = String(family.id);
  req.session.familyCode = true;
  req.session.familyCodeExpiresAt = expiresAt;
  req.session.isAdmin = false;
  req.session.isSuperAdmin = false;
  await new Promise((resolve, reject) => req.session.save((error) => error ? reject(error) : resolve()));
  await audit(req, "family_code_login", {
    familyId: String(family.id), guestName, temporaryUntil: expiresAt
  }, null);
  res.json({
    user: {
      ...publicUser({
        id: null, guest_id: guestId, email: null, display_name: guestName, is_admin: false,
        is_super_admin: false, is_active: true, family_id: family.id, family_name: family.name
      }),
      isFamilyCode: true,
      familyCodeExpiresAt: expiresAt
    }
  });
}));

app.post("/api/logout", requireUser, asyncRoute(async (req, res) => {
  const userId = req.session.userId;
  await audit(req, "logout", req.session.familyCode ? { guestName: req.session.guestName } : {}, userId);
  req.session.destroy((error) => {
    if (error) return res.status(500).json({ error: "Unable to sign out." });
    res.clearCookie("familycomms.sid").json({ ok: true });
  });
}));

app.post("/api/password-resets", passwordResetLimiter, asyncRoute(async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Enter a valid email address." });
  }

  const user = await pool.query(
    "SELECT id, email, display_name, family_id FROM users WHERE email = $1 AND is_active",
    [email]
  );
  if (user.rowCount > 0) {
    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `INSERT INTO password_resets (user_id, token_hash, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '1 hour')
         ON CONFLICT (user_id) DO UPDATE
         SET token_hash = EXCLUDED.token_hash, expires_at = EXCLUDED.expires_at, created_at = NOW()`,
        [user.rows[0].id, tokenHash]
      );
      await sendPasswordReset(user.rows[0].email, user.rows[0].display_name, token);
      await client.query("COMMIT");
      await audit(req, "password_reset_requested", { familyId: String(user.rows[0].family_id) }, user.rows[0].id);
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }
  res.status(202).json({
    message: "If an active account matches that email, a password reset link has been sent."
  });
}));

app.get("/api/password-resets/:token", asyncRoute(async (req, res) => {
  const tokenHash = crypto.createHash("sha256").update(req.params.token).digest("hex");
  const result = await pool.query(
    `SELECT u.email, u.display_name
     FROM password_resets r JOIN users u ON u.id = r.user_id
     WHERE r.token_hash = $1 AND r.expires_at > NOW() AND u.is_active`,
    [tokenHash]
  );
  if (result.rowCount === 0) {
    return res.status(404).json({ error: "This password reset link is invalid or expired." });
  }
  res.json({ email: result.rows[0].email, displayName: result.rows[0].display_name });
}));

app.post("/api/password-resets/:token", passwordResetLimiter, asyncRoute(async (req, res) => {
  const password = String(req.body.password ?? "");
  if (password.length < 12 || password.length > 128) {
    return res.status(400).json({ error: "Password must contain 12 to 128 characters." });
  }
  const tokenHash = crypto.createHash("sha256").update(req.params.token).digest("hex");
  const passwordHash = await bcrypt.hash(password, 12);
  const result = await pool.query(
    `WITH reset AS (
       SELECT r.user_id FROM password_resets r
       JOIN users u ON u.id = r.user_id
       WHERE r.token_hash = $1 AND r.expires_at > NOW() AND u.is_active
     ), updated AS (
       UPDATE users SET password_hash = $2
       WHERE id IN (SELECT user_id FROM reset)
       RETURNING id, family_id
     ), consumed AS (
       DELETE FROM password_resets WHERE token_hash = $1
       RETURNING user_id
     )
     SELECT updated.id, updated.family_id FROM updated
     JOIN consumed ON consumed.user_id = updated.id`,
    [tokenHash, passwordHash]
  );
  if (result.rowCount === 0) {
    return res.status(404).json({ error: "This password reset link is invalid or expired." });
  }
  const userId = result.rows[0].id;
  await audit(req, "password_reset_completed", {
    familyId: String(result.rows[0].family_id)
  }, userId);
  for (const socket of io.sockets.sockets.values()) {
    if (String(socket.request.session?.userId) === String(userId)) {
      socket.emit("account:changed");
      socket.disconnect(true);
    }
  }
  await pool.query("DELETE FROM sessions WHERE sess->>'userId' = $1", [String(userId)]);
  res.json({ ok: true });
}));

app.get("/api/admin/families", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id, name, code_hash IS NOT NULL AS code_configured, created_at FROM families
     ${req.currentUser.is_super_admin ? "" : "WHERE id = $1"}
     ORDER BY name`,
    req.currentUser.is_super_admin ? [] : [req.currentUser.family_id]
  );
  res.json({ families: result.rows.map((row) => ({
    id: String(row.id), name: row.name, codeConfigured: row.code_configured, createdAt: row.created_at
  })) });
}));

app.post("/api/admin/families", requireUser, requireAdmin, requirePlatformAdmin, asyncRoute(async (req, res) => {
  const name = String(req.body.name ?? "").trim();
  const code = String(req.body.code ?? "").trim().toLocaleLowerCase();
  if (name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: "Family name must contain 2 to 80 characters." });
  }
  if (code.length < 12 || code.length > 256) {
    return res.status(400).json({ error: "Family code must contain 12 to 256 characters." });
  }
  const codeHash = await bcrypt.hash(code, 12);
  const client = await pool.connect();
  let family;
  try {
    await client.query("BEGIN");
    const result = await client.query(
      "INSERT INTO families (name, code_hash) VALUES ($1, $2) RETURNING id, name, created_at",
      [name, codeHash]
    );
    family = result.rows[0];
    await client.query(
      "INSERT INTO rooms (name, created_by, family_id) VALUES ('Sala', $1, $2)",
      [req.currentUser.id, family.id]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(req, "family_created", { familyId: String(family.id), familyName: family.name });
  res.status(201).json({ family: { id: String(family.id), name: family.name, createdAt: family.created_at } });
}));

app.get("/api/admin/families/:familyId/deletion-preview", requireUser, requireAdmin, requirePlatformAdmin, asyncRoute(async (req, res) => {
  const familyId = String(req.params.familyId);
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Invalid family." });
  const family = await pool.query("SELECT name FROM families WHERE id = $1", [familyId]);
  if (!family.rowCount) return res.status(404).json({ error: "Family not found." });
  const accounts = await pool.query(
    `SELECT u.display_name, u.email, u.is_super_admin FROM users u
     JOIN family_memberships m ON m.user_id = u.id AND m.family_id = $1
     WHERE NOT EXISTS (SELECT 1 FROM family_memberships other WHERE other.user_id = u.id AND other.family_id <> $1)
     ORDER BY u.display_name, u.id`,
    [familyId]
  );
  const counts = await pool.query(
    `SELECT count(DISTINCT r.id)::int AS rooms, count(m.id)::int AS messages
     FROM rooms r LEFT JOIN messages m ON m.room_id = r.id WHERE r.family_id = $1`,
    [familyId]
  );
  res.json({
    name: family.rows[0].name, rooms: counts.rows[0].rooms, messages: counts.rows[0].messages,
    accounts: accounts.rows.map((row) => ({
      displayName: row.display_name, email: row.email, isSuperAdmin: row.is_super_admin
    }))
  });
}));

app.delete("/api/admin/families/:familyId", requireUser, requireAdmin, requirePlatformAdmin, asyncRoute(async (req, res) => {
  const familyId = String(req.params.familyId);
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Invalid family." });
  const client = await pool.connect();
  let deletedUsers = [];
  let affectedUsers = [];
  let deletedFiles = [];
  let familyName;
  try {
    await client.query("BEGIN");
    const family = await client.query("SELECT id, name FROM families WHERE id = $1 FOR UPDATE", [familyId]);
    if (!family.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Family not found." });
    }
    familyName = family.rows[0].name;
    if (req.body?.confirmName !== familyName) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Confirm the exact family name before deleting it." });
    }
    const affected = await client.query(
      `SELECT u.id FROM users u WHERE u.family_id = $1 OR EXISTS (
         SELECT 1 FROM family_memberships m WHERE m.user_id = u.id AND m.family_id = $1
       ) ORDER BY u.id FOR UPDATE`,
      [familyId]
    );
    affectedUsers = affected.rows.map((user) => String(user.id));
    const inconsistent = await client.query(
      `SELECT 1 FROM users u
       WHERE (u.family_id = $1 OR EXISTS (
         SELECT 1 FROM family_memberships member WHERE member.user_id = u.id AND member.family_id = $1
       )) AND NOT EXISTS (
         SELECT 1 FROM family_memberships primary_member
         WHERE primary_member.user_id = u.id AND primary_member.family_id = u.family_id
       ) LIMIT 1`,
      [familyId]
    );
    if (inconsistent.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "A user has an inconsistent family assignment. Correct it before deleting this family." });
    }
    const exclusive = await client.query(
      `SELECT u.id, u.is_super_admin FROM users u
       JOIN family_memberships m ON m.user_id = u.id AND m.family_id = $1
       WHERE NOT EXISTS (SELECT 1 FROM family_memberships other WHERE other.user_id = u.id AND other.family_id <> $1)`,
      [familyId]
    );
    if (exclusive.rows.some((user) => user.is_super_admin)) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Add each platform administrator to another family before deleting their last family." });
    }
    deletedUsers = exclusive.rows.map((user) => String(user.id));
    const references = await client.query(
      `SELECT
        EXISTS (SELECT 1 FROM rooms r WHERE r.family_id <> $1 AND r.created_by = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM messages m JOIN rooms r ON r.id = m.room_id
                WHERE r.family_id <> $1 AND m.user_id = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM message_reads mr JOIN messages m ON m.id = mr.message_id JOIN rooms r ON r.id = m.room_id
                WHERE r.family_id <> $1 AND mr.user_id = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM message_pins p JOIN messages m ON m.id = p.message_id JOIN rooms r ON r.id = m.room_id
                WHERE r.family_id <> $1 AND p.pinned_by = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM uploads u WHERE u.family_id <> $1 AND u.user_id = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM uploads u JOIN messages m ON m.image_url = '/api/uploads/' || u.id::text
                JOIN rooms r ON r.id = m.room_id
                WHERE r.family_id <> $1 AND u.user_id = ANY($2::bigint[])) OR
        EXISTS (SELECT 1 FROM family_registration_links l WHERE l.family_id <> $1 AND l.created_by = ANY($2::bigint[]))
        AS has_references`,
      [familyId, deletedUsers]
    );
    if (references.rows[0].has_references) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        error: "An account that would be deleted is referenced by another family's history or data. Add it to another family or resolve those references first."
      });
    }
    await client.query("SELECT id FROM rooms WHERE family_id = $1 ORDER BY id FOR UPDATE", [familyId]);
    await client.query("SELECT set_config('familycomms.deleting_family', $1, true)", [familyId]);
    await client.query("DELETE FROM rooms WHERE family_id = $1", [familyId]);
    await client.query("DELETE FROM family_memberships WHERE family_id = $1", [familyId]);
    await client.query(
      `UPDATE users SET family_id = (
         SELECT family_id FROM family_memberships WHERE user_id = users.id ORDER BY family_id LIMIT 1
       ) WHERE family_id = $1 AND NOT (id = ANY($2::bigint[]))`,
      [familyId, deletedUsers]
    );
    await client.query(
      `UPDATE uploads u SET family_id = (
         SELECT min(r.family_id) FROM messages m JOIN rooms r ON r.id = m.room_id
         WHERE m.image_url = '/api/uploads/' || u.id::text
       )
       WHERE u.family_id = $1 AND u.kind = 'message' AND EXISTS (
         SELECT 1 FROM messages m WHERE m.image_url = '/api/uploads/' || u.id::text
       )`,
      [familyId]
    );
    await client.query(
      `UPDATE uploads u SET family_id = owner.family_id
       FROM users owner WHERE u.family_id = $1 AND u.kind = 'avatar'
       AND u.user_id = owner.id AND NOT (owner.id = ANY($2::bigint[]))`,
      [familyId, deletedUsers]
    );
    const uploads = await client.query("SELECT file_name FROM uploads WHERE family_id = $1 FOR UPDATE", [familyId]);
    if (uploads.rows.some((row) => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.webp$/i.test(row.file_name))) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "An upload has an invalid filename. Resolve it before deleting this family." });
    }
    deletedFiles = uploads.rows.map((row) => row.file_name);
    await client.query(
      "INSERT INTO upload_file_deletions (file_name) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING",
      [deletedFiles]
    );
    await client.query("DELETE FROM uploads WHERE family_id = $1", [familyId]);
    await client.query("DELETE FROM family_registration_links WHERE family_id = $1", [familyId]);
    await client.query("UPDATE audit_logs SET family_id = NULL WHERE family_id = $1", [familyId]);
    await client.query("UPDATE audit_logs SET user_id = NULL WHERE user_id = ANY($1::bigint[])", [deletedUsers]);
    await client.query(
      "DELETE FROM sessions WHERE sess->>'familyId' = $1 OR sess->>'userId' = ANY($2::text[])",
      [familyId, deletedUsers]
    );
    await client.query("DELETE FROM users WHERE id = ANY($1::bigint[])", [deletedUsers]);
    await client.query("DELETE FROM families WHERE id = $1", [familyId]);
    if (familyName.toLowerCase() === "default family") {
      await client.query("INSERT INTO app_migrations (name) VALUES ('default_family_deleted') ON CONFLICT DO NOTHING");
    }
    await client.query(
      `INSERT INTO audit_logs (user_id, family_id, action, ip_address, details)
       VALUES ($1, NULL, 'family_deleted', $2, $3)`,
      [req.currentUser.id, getIp(req), { familyId, familyName, deletedAccountCount: deletedUsers.length }]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  let cleanupPending = null;
  try {
    await cleanupDeletedUploads();
    const pending = await pool.query(
      "SELECT count(*)::int AS count FROM upload_file_deletions WHERE file_name = ANY($1::text[])",
      [deletedFiles]
    );
    cleanupPending = pending.rows[0].count;
  } catch (error) {
    console.error("Family was deleted, but upload cleanup could not be completed:", error);
  }
  for (const socket of io.sockets.sockets.values()) {
    if (String(socket.request.session?.familyId) === familyId ||
        affectedUsers.includes(String(socket.request.session?.userId))) {
      if (socket.request.sessionID === req.sessionID && socket.id === req.body?.socketId) {
        if (String(socket.request.session.familyId) === familyId) socket.disconnect(true);
        continue;
      }
      socket.emit("account:changed");
      socket.disconnect(true);
    }
  }
  res.json({ ok: true, cleanupPending });
}));

app.patch("/api/admin/families/:familyId/code", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const familyId = String(req.params.familyId);
  const code = String(req.body.code ?? "").trim().toLocaleLowerCase();
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Invalid family." });
  if (code.length < 12 || code.length > 256) {
    return res.status(400).json({ error: "Family code must contain 12 to 256 characters." });
  }
  if (!req.currentUser.is_super_admin && String(req.currentUser.family_id) !== familyId) {
    return res.status(404).json({ error: "Family not found." });
  }
  const codeHash = await bcrypt.hash(code, 12);
  const result = await pool.query(
    "UPDATE families SET code_hash = $2 WHERE id = $1 RETURNING id, name",
    [familyId, codeHash]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "Family not found." });
  await audit(req, "family_code_changed", { familyId });
  await pool.query("DELETE FROM sessions WHERE sess->>'familyCode' = 'true' AND sess->>'familyId' = $1", [familyId]);
  for (const socket of io.sockets.sockets.values()) {
    if (socket.request.session?.familyCode && socket.request.session.familyId === familyId) {
      socket.emit("account:changed");
      socket.disconnect(true);
    }
  }
  res.json({ family: { id: String(result.rows[0].id), name: result.rows[0].name } });
}));

app.post("/api/admin/registration-links", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const familyId = String(req.body.familyId ?? "");
  const maxUses = req.body.maxUses;
  if (!/^\d+$/.test(familyId) || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 10000) {
    return res.status(400).json({ error: "Choose a family and a usage limit between 1 and 10,000." });
  }
  if (!req.currentUser.is_super_admin && familyId !== String(req.currentUser.family_id)) {
    return res.status(403).json({ error: "You can only create links for your current family." });
  }
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const result = await pool.query(
    `INSERT INTO family_registration_links (family_id, created_by, token_hash, max_uses, expires_at)
     SELECT id, $2, $3, $4, NOW() + INTERVAL '1 day' FROM families WHERE id = $1
     RETURNING id, expires_at`,
    [familyId, req.currentUser.id, tokenHash, maxUses]
  );
  if (!result.rowCount) return res.status(404).json({ error: "Family not found." });
  await audit(req, "family_registration_link_created", { familyId, linkId: String(result.rows[0].id), maxUses });
  res.status(201).json({
    url: `${config.appUrl}/?join=${encodeURIComponent(token)}`,
    expiresAt: result.rows[0].expires_at
  });
}));

app.get("/api/admin/users", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT u.id, u.email, u.display_name, u.is_admin, u.is_super_admin, u.is_active,
            u.family_id, u.avatar_url, u.created_at,
            json_agg(json_build_object('id', f.id::text, 'name', f.name, 'isAdmin', m.is_admin)
                     ORDER BY f.name, f.id) AS memberships
     FROM users u JOIN family_memberships m ON m.user_id = u.id
     JOIN families f ON f.id = m.family_id
     ${req.currentUser.is_super_admin ? "" : "WHERE m.family_id = $1"}
     GROUP BY u.id
     ORDER BY u.created_at DESC`,
    req.currentUser.is_super_admin ? [] : [req.currentUser.family_id]
  );
  res.json({ users: result.rows.map((row) => ({
    ...publicUser(row), memberships: row.memberships, createdAt: row.created_at
  })) });
}));

app.post("/api/admin/users", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  const displayName = String(req.body.displayName ?? "").trim();
  const requestedFamilyId = String(req.body.familyId ?? "");
  const familyId = req.currentUser.is_super_admin ? requestedFamilyId : String(req.currentUser.family_id);
  const isAdmin = req.body.isAdmin === true;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || displayName.length < 2 || displayName.length > 80) {
    return res.status(400).json({ error: "Enter a valid email and a name between 2 and 80 characters." });
  }
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Choose a family for this user." });
  const family = await pool.query("SELECT id, name FROM families WHERE id = $1", [familyId]);
  if (family.rowCount === 0) return res.status(404).json({ error: "Family not found." });

  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const client = await pool.connect();
  let createdUser;
  try {
    await client.query("BEGIN");
    const userResult = await client.query(
      `INSERT INTO users (email, display_name, family_id, is_admin)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT DO NOTHING
       RETURNING id, email, display_name, is_admin, is_super_admin, is_active, family_id, created_at`,
      [email, displayName, familyId, isAdmin]
    );
    if (userResult.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "A user with that email already exists." });
    }
    createdUser = userResult.rows[0];
    await client.query(
      "INSERT INTO family_memberships (user_id, family_id, is_admin) VALUES ($1, $2, $3)",
      [createdUser.id, familyId, isAdmin]
    );
    await client.query(
      `INSERT INTO rooms (name, created_by, family_id)
       VALUES ('Sala', $1, $2) ON CONFLICT (family_id, name) DO NOTHING`,
      [createdUser.id, familyId]
    );
    await client.query(
      "INSERT INTO invitations (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '7 days')",
      [createdUser.id, tokenHash]
    );
    await sendInvitation(email, displayName, token);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(req, "user_invited", {
    email, invitedUserId: String(createdUser.id), familyId, isAdmin
  });
  res.status(201).json({ user: { ...publicUser(createdUser), createdAt: createdUser.created_at } });
}));

app.patch("/api/admin/users/:userId", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const userId = String(req.params.userId);
  if (!/^\d+$/.test(userId)) return res.status(400).json({ error: "Invalid user." });
  const familyId = req.currentUser.is_super_admin
    ? String(req.body.familyId ?? "")
    : String(req.currentUser.family_id);
  const isAdmin = req.body.isAdmin === true;
  if (!/^\d+$/.test(familyId)) return res.status(400).json({ error: "Choose a valid family." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const target = await client.query("SELECT id, is_super_admin FROM users WHERE id = $1 FOR UPDATE", [userId]);
    if (target.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "User not found." });
    }
    if (target.rows[0].is_super_admin && !req.currentUser.is_super_admin) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "Platform administrator roles cannot be changed here." });
    }
    if (!req.currentUser.is_super_admin) {
      const membership = await client.query(
        "SELECT 1 FROM family_memberships WHERE user_id = $1 AND family_id = $2",
        [userId, familyId]
      );
      if (membership.rowCount === 0) {
        await client.query("ROLLBACK");
        return res.status(404).json({ error: "User not found in this family." });
      }
    }
    const result = await client.query(
      `INSERT INTO family_memberships (user_id, family_id, is_admin)
       SELECT $1, id, $3 FROM families WHERE id = $2
       ON CONFLICT (user_id, family_id) DO UPDATE SET is_admin = EXCLUDED.is_admin
       RETURNING family_id`,
      [userId, familyId, isAdmin]
    );
    if (result.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Family not found." });
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(req, "user_assignment_changed", { userId, familyId, isAdmin });
  for (const socket of io.sockets.sockets.values()) {
    if (String(socket.request.session?.userId) === userId) {
      socket.emit("account:changed");
      socket.disconnect(true);
    }
  }
  res.json({ ok: true });
}));

app.delete("/api/admin/users/:userId/families/:familyId", requireUser, requireAdmin, requirePlatformAdmin, asyncRoute(async (req, res) => {
  const userId = String(req.params.userId);
  const familyId = String(req.params.familyId);
  if (!/^\d+$/.test(userId) || !/^\d+$/.test(familyId)) {
    return res.status(400).json({ error: "Invalid user or family." });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const target = await client.query("SELECT id, is_super_admin FROM users WHERE id = $1 FOR UPDATE", [userId]);
    if (target.rowCount === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "User not found." });
    }
    if (target.rows[0].is_super_admin) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "Platform administrator memberships cannot be removed here." });
    }
    const memberships = await client.query(
      "SELECT family_id FROM family_memberships WHERE user_id = $1 ORDER BY family_id",
      [userId]
    );
    if (!memberships.rows.some((row) => String(row.family_id) === familyId)) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Family membership not found." });
    }
    if (memberships.rowCount < 2) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "A user must belong to at least one family." });
    }
    await client.query("DELETE FROM family_memberships WHERE user_id = $1 AND family_id = $2", [userId, familyId]);
    await client.query(
      `UPDATE users SET family_id = (SELECT family_id FROM family_memberships WHERE user_id = $1 ORDER BY family_id LIMIT 1)
       WHERE id = $1 AND family_id = $2`,
      [userId, familyId]
    );
    await client.query("DELETE FROM sessions WHERE sess->>'userId' = $1 AND sess->>'familyId' = $2", [userId, familyId]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(req, "family_membership_removed", { userId, familyId });
  for (const socket of io.sockets.sockets.values()) {
    if (String(socket.request.session?.userId) === userId && String(socket.request.session?.familyId) === familyId) {
      socket.emit("account:changed");
      socket.disconnect(true);
    }
  }
  res.json({ ok: true });
}));

function registrationTokenHash(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function lockAvailableRegistrationLink(client, linkId) {
  const locked = await client.query("SELECT id FROM family_registration_links WHERE id = $1 FOR UPDATE", [linkId]);
  if (!locked.rowCount) return null;
  const available = await client.query(
    `SELECT l.id, l.family_id, f.name AS family_name
     FROM family_registration_links l JOIN families f ON f.id = l.family_id
     WHERE l.id = $1 AND l.expires_at > clock_timestamp() AND l.uses_count < l.max_uses`,
    [linkId]
  );
  return available.rows[0] ?? null;
}

const invalidRegistrationLink = "This family registration link is invalid, expired, or has reached its limit.";

app.get("/api/family-registration/:token", registrationLimiter, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT f.name, l.expires_at FROM family_registration_links l JOIN families f ON f.id = l.family_id
     WHERE l.token_hash = $1 AND l.expires_at > NOW() AND l.uses_count < l.max_uses`,
    [registrationTokenHash(req.params.token)]
  );
  if (!result.rowCount) return res.status(404).json({ error: invalidRegistrationLink });
  res.json({ familyName: result.rows[0].name, expiresAt: result.rows[0].expires_at });
}));

app.post("/api/family-registration/:token/join", registrationLimiter, requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) return res.status(403).json({ error: "Sign in with a registered account to join." });
  const client = await pool.connect();
  let link;
  let added;
  try {
    await client.query("BEGIN");
    const found = await client.query("SELECT id FROM family_registration_links WHERE token_hash = $1",
      [registrationTokenHash(req.params.token)]);
    link = found.rowCount ? await lockAvailableRegistrationLink(client, found.rows[0].id) : null;
    if (!link) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: invalidRegistrationLink });
    }
    const membership = await client.query(
      `INSERT INTO family_memberships (user_id, family_id, is_admin) VALUES ($1, $2, FALSE)
       ON CONFLICT DO NOTHING RETURNING user_id`,
      [req.currentUser.id, link.family_id]
    );
    added = membership.rowCount > 0;
    if (added) await client.query("UPDATE family_registration_links SET uses_count = uses_count + 1 WHERE id = $1", [link.id]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  if (added) await audit(req, "family_registration_joined", { familyId: String(link.family_id), linkId: String(link.id) });
  res.json({ familyId: String(link.family_id), familyName: link.family_name, alreadyMember: !added });
}));

app.post("/api/family-registration/:token/verify-email", registrationLimiter, asyncRoute(async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  const displayName = String(req.body.displayName ?? "").trim();
  if (email.length > 320 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      displayName.length < 2 || displayName.length > 80) {
    return res.status(400).json({ error: "Enter a valid email and a name between 2 and 80 characters." });
  }
  if (!config.emailNotificationsEnabled) {
    return res.status(503).json({ error: "Email verification is unavailable because email notifications are disabled." });
  }
  const token = crypto.randomBytes(32).toString("hex");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const link = await client.query(
      `SELECT l.id, f.name FROM family_registration_links l JOIN families f ON f.id = l.family_id
       WHERE l.token_hash = $1 AND l.expires_at > clock_timestamp() AND l.uses_count < l.max_uses`,
      [registrationTokenHash(req.params.token)]
    );
    if (!link.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: invalidRegistrationLink });
    }
    if ((await client.query("SELECT 1 FROM users WHERE email = $1", [email])).rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "An account with that email already exists. Sign in to join instead." });
    }
    await client.query(
      `INSERT INTO family_registration_verifications (link_id, email, display_name, token_hash)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (link_id, email) DO UPDATE
       SET display_name = EXCLUDED.display_name, token_hash = EXCLUDED.token_hash, created_at = NOW()`,
      [link.rows[0].id, email, displayName, registrationTokenHash(token)]
    );
    try {
      await sendRegistrationVerification(email, displayName, link.rows[0].name, token);
    } catch (error) {
      console.error("Unable to send registration verification:", error);
      await client.query("ROLLBACK");
      return res.status(503).json({ error: "Unable to send the verification email. Please try again later." });
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  res.status(202).json({ message: "Check your email to verify your address and set a password before the family link expires or reaches its limit." });
}));

app.get("/api/family-registration-verifications/:token", registrationLimiter, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT v.email, v.display_name, f.name AS family_name
     FROM family_registration_verifications v
     JOIN family_registration_links l ON l.id = v.link_id JOIN families f ON f.id = l.family_id
     WHERE v.token_hash = $1 AND l.expires_at > NOW() AND l.uses_count < l.max_uses`,
    [registrationTokenHash(req.params.token)]
  );
  if (!result.rowCount) return res.status(404).json({ error: invalidRegistrationLink });
  res.json({ email: result.rows[0].email, displayName: result.rows[0].display_name, familyName: result.rows[0].family_name });
}));

app.post("/api/family-registration-verifications/:token", registrationLimiter, asyncRoute(async (req, res) => {
  const password = String(req.body.password ?? "");
  if (password.length < 12 || password.length > 128) {
    return res.status(400).json({ error: "Password must contain 12 to 128 characters." });
  }
  const tokenHash = registrationTokenHash(req.params.token);
  const passwordHash = await bcrypt.hash(password, 12);
  const client = await pool.connect();
  let link;
  let user;
  try {
    await client.query("BEGIN");
    const found = await client.query("SELECT link_id FROM family_registration_verifications WHERE token_hash = $1", [tokenHash]);
    link = found.rowCount ? await lockAvailableRegistrationLink(client, found.rows[0].link_id) : null;
    if (!link) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: invalidRegistrationLink });
    }
    const verification = await client.query(
      "SELECT email, display_name FROM family_registration_verifications WHERE token_hash = $1 AND link_id = $2 FOR UPDATE",
      [tokenHash, link.id]
    );
    if (!verification.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: invalidRegistrationLink });
    }
    const created = await client.query(
      `INSERT INTO users (email, display_name, family_id, password_hash, is_active)
       VALUES ($1, $2, $3, $4, TRUE) ON CONFLICT (email) DO NOTHING RETURNING id`,
      [verification.rows[0].email, verification.rows[0].display_name, link.family_id, passwordHash]
    );
    if (!created.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "An account with that email already exists. Sign in to join instead." });
    }
    user = created.rows[0];
    await client.query("INSERT INTO family_memberships (user_id, family_id) VALUES ($1, $2)", [user.id, link.family_id]);
    await client.query("UPDATE family_registration_links SET uses_count = uses_count + 1 WHERE id = $1", [link.id]);
    await client.query("DELETE FROM family_registration_verifications WHERE token_hash = $1", [tokenHash]);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(req, "family_registration_completed", { familyId: String(link.family_id), linkId: String(link.id) }, user.id);
  res.json({ ok: true });
}));

app.get("/api/invitations/:token", asyncRoute(async (req, res) => {
  const tokenHash = crypto.createHash("sha256").update(req.params.token).digest("hex");
  const result = await pool.query(
    `SELECT u.email, u.display_name
     FROM invitations i JOIN users u ON u.id = i.user_id
     WHERE i.token_hash = $1 AND i.expires_at > NOW() AND NOT u.is_active`,
    [tokenHash]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "This invitation is invalid or expired." });
  res.json({ email: result.rows[0].email, displayName: result.rows[0].display_name });
}));

app.post("/api/invitations/:token", loginLimiter, asyncRoute(async (req, res) => {
  const password = String(req.body.password ?? "");
  if (password.length < 12 || password.length > 128) {
    return res.status(400).json({ error: "Password must contain 12 to 128 characters." });
  }
  const tokenHash = crypto.createHash("sha256").update(req.params.token).digest("hex");
  const passwordHash = await bcrypt.hash(password, 12);
  const result = await pool.query(
    `WITH accepted AS (
       SELECT i.user_id FROM invitations i JOIN users u ON u.id = i.user_id
       WHERE i.token_hash = $1 AND i.expires_at > NOW() AND NOT u.is_active
     ), activated AS (
       UPDATE users SET password_hash = $2, is_active = TRUE
       WHERE id IN (SELECT user_id FROM accepted) RETURNING id
     )
     DELETE FROM invitations WHERE token_hash = $1 AND user_id IN (SELECT id FROM activated)
     RETURNING user_id`,
    [tokenHash, passwordHash]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "This invitation is invalid or expired." });
  const userId = result.rows[0].user_id;
  await audit(req, "invitation_accepted", {}, userId);
  const activatedUser = await pool.query(
    `SELECT u.id, u.email, u.display_name, (m.is_admin OR u.is_super_admin) AS is_admin,
            u.is_super_admin, u.is_active, m.family_id, u.avatar_url, f.name AS family_name
     FROM users u JOIN family_memberships m ON m.user_id = u.id AND m.family_id = u.family_id
     JOIN families f ON f.id = m.family_id WHERE u.id = $1`,
    [userId]
  );
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ error: "Account activated, but sign-in could not be completed. Sign in normally." });
    req.session.userId = String(activatedUser.rows[0].id);
    req.session.familyId = String(activatedUser.rows[0].family_id);
    req.session.isAdmin = activatedUser.rows[0].is_admin;
    req.session.isSuperAdmin = activatedUser.rows[0].is_super_admin;
    req.session.save((saveError) => {
      if (saveError) {
        return res.status(500).json({ error: "Account activated, but sign-in could not be completed. Sign in normally." });
      }
      res.json({ ok: true, user: publicUser(activatedUser.rows[0]) });
    });
  });
}));

app.get("/api/rooms", requireUser, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT r.id, r.name, r.created_at, u.display_name AS created_by,
            MAX(m.created_at) AS latest_activity
     FROM rooms r JOIN users u ON u.id = r.created_by
     LEFT JOIN messages m ON m.room_id = r.id
     WHERE r.family_id = $1 AND ($2 = FALSE OR r.name = 'Sala')
     GROUP BY r.id, r.name, r.created_at, u.display_name
     ORDER BY (r.name = 'Sala') DESC,
              COALESCE(MAX(m.created_at), r.created_at) DESC,
              r.id DESC`,
    [req.currentUser.family_id, Boolean(req.session.familyCode)]
  );
  res.json({ rooms: result.rows.map((row) => ({
    id: String(row.id), name: row.name, createdAt: row.created_at, createdBy: row.created_by,
    latestActivity: row.latest_activity
  })) });
}));

app.post("/api/rooms", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary family-code sessions cannot create chatrooms." });
  }
  const name = String(req.body.name ?? "").trim();
  if (name.length < 2 || name.length > 60) {
    return res.status(400).json({ error: "Room name must contain 2 to 60 characters." });
  }
  const result = await pool.query(
    `INSERT INTO rooms (name, created_by, family_id)
     VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING id, name, created_at`,
    [name, req.currentUser.id, req.currentUser.family_id]
  );
  if (result.rowCount === 0) return res.status(409).json({ error: "A room with that name already exists." });
  const room = { id: String(result.rows[0].id), name: result.rows[0].name, createdAt: result.rows[0].created_at };
  await audit(req, "room_created", { roomId: room.id, roomName: room.name });
  const recipients = await pool.query(
    `SELECT u.email FROM users u JOIN family_memberships m ON m.user_id = u.id
     WHERE u.is_active AND m.family_id = $1 AND u.id <> $2`,
    [req.currentUser.family_id, req.currentUser.id]
  );
  const notifications = await notifyRoomCreated(recipients.rows, room);
  for (const notification of notifications) {
    if (notification.status === "rejected") {
      console.error("Room notification email failed:", notification.reason);
    }
  }
  res.status(201).json({ room });
}));

app.get("/api/admin/rooms", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT r.id, r.name, r.created_at, r.family_id, f.name AS family_name,
            u.display_name AS created_by, MAX(m.created_at) AS latest_activity
     FROM rooms r
     JOIN families f ON f.id = r.family_id
     JOIN users u ON u.id = r.created_by
     LEFT JOIN messages m ON m.room_id = r.id
     ${req.currentUser.is_super_admin ? "" : "WHERE r.family_id = $1"}
     GROUP BY r.id, r.name, r.created_at, r.family_id, f.name, u.display_name
     ORDER BY f.name, (r.name = 'Sala') DESC,
              COALESCE(MAX(m.created_at), r.created_at) DESC, r.id DESC`,
    req.currentUser.is_super_admin ? [] : [req.currentUser.family_id]
  );
  res.json({ rooms: result.rows.map((row) => ({
    id: String(row.id), name: row.name, createdAt: row.created_at,
    createdBy: row.created_by, familyId: String(row.family_id), familyName: row.family_name,
    latestActivity: row.latest_activity
  })) });
}));

app.delete("/api/rooms/:roomId", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const roomId = String(req.params.roomId);
  if (!/^\d+$/.test(roomId)) return res.status(400).json({ error: "Invalid room." });
  const sala = await pool.query(
    "SELECT 1 FROM rooms WHERE id = $1 AND name = 'Sala' AND ($2 OR family_id = $3)",
    [roomId, req.currentUser.is_super_admin, req.currentUser.family_id]
  );
  if (sala.rowCount > 0) return res.status(409).json({ error: "The default Sala room cannot be deleted." });
  const result = await pool.query(
    `DELETE FROM rooms
     WHERE id = $1 AND ($2 OR family_id = $3)
     RETURNING id, name, family_id`,
    [roomId, req.currentUser.is_super_admin, req.currentUser.family_id]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "Chatroom not found." });
  const room = result.rows[0];
  await audit(req, "room_deleted", {
    roomId: String(room.id), roomName: room.name, familyId: String(room.family_id)
  });
  io.to(`room:${room.id}`).emit("room:deleted");
  res.json({ ok: true });
}));

function messageResponse(row) {
  return {
    id: String(row.id), body: row.body, imageUrl: row.image_url, ipAddress: row.ip_address,
    createdAt: row.created_at, userId: row.guest_id ? `guest:${row.guest_id}` : String(row.user_id),
    displayName: row.display_name, avatarUrl: row.avatar_url, isGuest: Boolean(row.guest_id),
    readers: row.readers
  };
}

async function saveChatMessage({ roomId, body, imageUrl, user, familyCode, ipAddress }) {
  const normalizedBody = String(body ?? "").trim();
  const normalizedId = String(roomId ?? "");
  const uploadMatch = /^\/api\/uploads\/([0-9a-f-]{36})$/i.exec(String(imageUrl ?? ""));
  if (!/^\d+$/.test(normalizedId) || (!normalizedBody && !uploadMatch) || normalizedBody.length > 4000) {
    return { error: "Message must contain text or an image, with at most 4,000 characters." };
  }
  const room = await pool.query(
    "SELECT name FROM rooms WHERE id = $1 AND family_id = $2",
    [normalizedId, user.family_id]
  );
  if (room.rowCount === 0) return { error: "Chatroom no longer exists." };
  if (room.rows[0].name === "Sala" && containsHyperlink(normalizedBody)) {
    return { error: "Links are not allowed in Sala. Use plain text only." };
  }
  if (room.rows[0].name === "Sala" && uploadMatch) {
    return { error: "Images are not allowed in Sala." };
  }
  let storedImageUrl = null;
  if (uploadMatch) {
    const image = await pool.query(
      `SELECT 1 FROM uploads
       WHERE id = $1 AND user_id = $2 AND family_id = $3 AND kind = 'message'`,
      [uploadMatch[1], user.id, user.family_id]
    );
    if (image.rowCount === 0) return { error: "Image upload not found." };
    storedImageUrl = `/api/uploads/${uploadMatch[1]}`;
  }
  const result = await pool.query(
    `WITH inserted AS (
       INSERT INTO messages (room_id, user_id, body, image_url, ip_address, guest_name, guest_id)
       SELECT r.id, $2, $3, $7, $4, $8, $9 FROM rooms r
       WHERE r.id = $1 AND r.family_id = $5 AND ($6 = FALSE OR r.name = 'Sala')
       RETURNING id, body, image_url, ip_address, created_at, user_id, guest_name, guest_id
     ), audited AS (
       INSERT INTO audit_logs (user_id, family_id, action, ip_address, details)
       SELECT user_id, $5, 'message_sent', $4,
              jsonb_build_object('roomId', $1::text, 'messageId', id::text, 'guestName', guest_name)
       FROM inserted
     )
     SELECT i.*, COALESCE(i.guest_name, u.display_name) AS display_name, u.avatar_url
     FROM inserted i LEFT JOIN users u ON u.id = i.user_id`,
    [normalizedId, user.id, normalizedBody, ipAddress, user.family_id,
      Boolean(familyCode), storedImageUrl,
      user.guest_id ? user.display_name : null, user.guest_id ?? null]
  );
  if (result.rowCount === 0) return { error: "Chatroom no longer exists." };
  const row = result.rows[0];
  return {
    message: {
      id: String(row.id), body: row.body, imageUrl: row.image_url,
      ipAddress: row.ip_address, createdAt: row.created_at,
      userId: row.guest_id ? `guest:${row.guest_id}` : String(row.user_id),
      displayName: row.display_name, avatarUrl: row.avatar_url,
      isGuest: Boolean(row.guest_id), roomId: normalizedId, readers: []
    }
  };
}

app.post("/api/rooms/:roomId/messages", requireUser, asyncRoute(async (req, res) => {
  const result = await saveChatMessage({
    roomId: req.params.roomId,
    body: req.body?.body,
    imageUrl: req.body?.imageUrl,
    user: req.currentUser,
    familyCode: req.session.familyCode,
    ipAddress: getIp(req)
  });
  if (result.error) return res.status(400).json({ error: result.error });
  io.to(`room:${req.params.roomId}`).emit("message:new", result.message);
  res.status(201).json({ message: result.message });
}));

app.get("/api/rooms/:roomId/messages", requireUser, asyncRoute(async (req, res) => {
  const beforeId = String(req.query.before ?? "");
  const search = String(req.query.q ?? "").trim();
  if (beforeId && !/^\d+$/.test(beforeId)) {
    return res.status(400).json({ error: "Invalid message cursor." });
  }
  if (search.length > 200) return res.status(400).json({ error: "Search must contain at most 200 characters." });
  const access = await pool.query(
    "SELECT 1 FROM rooms WHERE id = $1 AND family_id = $2 AND ($3 = FALSE OR name = 'Sala')", [
    req.params.roomId, req.currentUser.family_id, Boolean(req.session.familyCode)
  ]);
  if (access.rowCount === 0) return res.status(404).json({ error: "Chatroom not found." });
  const result = await pool.query(
    `SELECT m.id, m.body, m.image_url, m.ip_address, m.created_at,
            m.user_id, m.guest_id, COALESCE(m.guest_name, u.display_name) AS display_name, u.avatar_url,
            COALESCE((
              SELECT json_agg(json_build_object('id', reader.id::text, 'displayName', reader.display_name)
                              ORDER BY mr.read_at, reader.id)
              FROM message_reads mr JOIN users reader ON reader.id = mr.user_id
              WHERE mr.message_id = m.id
            ), '[]'::json) AS readers
     FROM messages m
     LEFT JOIN users u ON u.id = m.user_id
     JOIN rooms r ON r.id = m.room_id AND r.family_id = $2
       AND ($3 = FALSE OR r.name = 'Sala')
     WHERE m.room_id = $1 AND ($4 = '' OR m.id < $4::bigint)
       AND ($5 = '' OR POSITION(lower($5) IN lower(m.body)) > 0)
     ORDER BY m.id DESC LIMIT 31`,
    [req.params.roomId, req.currentUser.family_id, Boolean(req.session.familyCode), beforeId, search]
  );
  const hasMore = result.rows.length > 30;
  const rows = result.rows.slice(0, 30);
  res.json({ messages: rows.map(messageResponse), nextCursor: hasMore ? String(rows.at(-1).id) : null });
}));

app.get("/api/rooms/:roomId/pins", requireUser, asyncRoute(async (req, res) => {
  const roomId = String(req.params.roomId);
  const access = await pool.query(
    "SELECT 1 FROM rooms WHERE id = $1 AND family_id = $2 AND ($3 = FALSE OR name = 'Sala')",
    [roomId, req.currentUser.family_id, Boolean(req.session.familyCode)]
  );
  if (access.rowCount === 0) return res.status(404).json({ error: "Chatroom not found." });
  const result = await pool.query(
    `SELECT m.id, m.body, m.image_url, m.ip_address, m.created_at,
            m.user_id, m.guest_id, COALESCE(m.guest_name, u.display_name) AS display_name, u.avatar_url,
            p.pinned_at, pin_user.display_name AS pinned_by,
            COALESCE((
              SELECT json_agg(json_build_object('id', reader.id::text, 'displayName', reader.display_name)
                              ORDER BY mr.read_at, reader.id)
              FROM message_reads mr JOIN users reader ON reader.id = mr.user_id
              WHERE mr.message_id = m.id
            ), '[]'::json) AS readers
     FROM message_pins p JOIN messages m ON m.id = p.message_id
     JOIN rooms r ON r.id = m.room_id AND r.family_id = $2
       AND ($3 = FALSE OR r.name = 'Sala')
     LEFT JOIN users u ON u.id = m.user_id JOIN users pin_user ON pin_user.id = p.pinned_by
     WHERE m.room_id = $1 ORDER BY p.pinned_at DESC, m.id DESC`,
    [roomId, req.currentUser.family_id, Boolean(req.session.familyCode)]
  );
  res.json({ pins: result.rows.map((row) => ({
    ...messageResponse(row), pinnedAt: row.pinned_at, pinnedBy: row.pinned_by
  })) });
}));

async function changePin(req, res, pinned) {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary sessions cannot change pinned messages." });
  }
  const { roomId, messageId } = req.params;
  if (!/^\d+$/.test(roomId) || !/^\d+$/.test(messageId)) {
    return res.status(400).json({ error: "Invalid room or message." });
  }
  const target = await pool.query(
    `SELECT m.id FROM messages m JOIN rooms r ON r.id = m.room_id
     WHERE m.id = $1 AND r.id = $2 AND r.family_id = $3`,
    [messageId, roomId, req.currentUser.family_id]
  );
  if (target.rowCount === 0) return res.status(404).json({ error: "Message not found." });
  const result = pinned
    ? await pool.query(
      `INSERT INTO message_pins (message_id, pinned_by)
       VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING message_id`,
      [messageId, req.currentUser.id]
    )
    : await pool.query("DELETE FROM message_pins WHERE message_id = $1 RETURNING message_id", [messageId]);
  if (result.rowCount) {
    await audit(req, pinned ? "message_pinned" : "message_unpinned", { roomId, messageId });
    io.to(`room:${roomId}`).emit("pins:changed", { roomId });
  }
  res.json({ ok: true });
}

app.put("/api/rooms/:roomId/pins/:messageId", requireUser, asyncRoute((req, res) => changePin(req, res, true)));
app.delete("/api/rooms/:roomId/pins/:messageId", requireUser, asyncRoute((req, res) => changePin(req, res, false)));

app.post("/api/rooms/:roomId/reads", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary sessions cannot record read receipts." });
  }
  const roomId = String(req.params.roomId);
  const ids = req.body.messageIds;
  if (!/^\d+$/.test(roomId) || !Array.isArray(ids) || ids.length === 0 || ids.length > 100 ||
      ids.some((id) => typeof id !== "string" || !/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n) ||
      new Set(ids).size !== ids.length) {
    return res.status(400).json({ error: "Provide up to 100 distinct valid message IDs." });
  }
  const access = await pool.query(
    "SELECT 1 FROM rooms WHERE id = $1 AND family_id = $2",
    [roomId, req.currentUser.family_id]
  );
  if (access.rowCount === 0) return res.status(404).json({ error: "Chatroom not found." });
  const messages = await pool.query(
    "SELECT id FROM messages WHERE room_id = $1 AND id = ANY($2::bigint[])",
    [roomId, ids]
  );
  if (messages.rowCount !== ids.length) return res.status(404).json({ error: "Message not found in this room." });
  const result = await pool.query(
    `INSERT INTO message_reads (message_id, user_id)
     SELECT m.id, $3 FROM messages m JOIN rooms r ON r.id = m.room_id
     WHERE m.room_id = $1 AND m.id = ANY($2::bigint[]) AND r.family_id = $4 AND m.user_id IS DISTINCT FROM $3
     ON CONFLICT DO NOTHING RETURNING message_id`,
    [roomId, ids, req.currentUser.id, req.currentUser.family_id]
  );
  const messageIds = result.rows.map((row) => String(row.message_id));
  if (messageIds.length) {
    io.to(`room:${roomId}`).emit("message:read", {
      roomId, messageIds, reader: { id: String(req.currentUser.id), displayName: req.currentUser.display_name }
    });
  }
  res.json({ ok: true });
}));

app.put("/api/device-status", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary sessions cannot report device status." });
  }
  const latitude = req.body?.latitude;
  const longitude = req.body?.longitude;
  const accuracy = req.body?.accuracy;
  const batteryLevel = req.body?.batteryLevel;
  const deviceId = String(req.body?.deviceId ?? "").trim();
  const deviceName = String(req.body?.deviceName ?? "").trim();
  const deviceModel = String(req.body?.deviceModel ?? "").trim();
  const platform = String(req.body?.platform ?? "").trim();
  if (!/^[A-Za-z0-9._:-]{8,128}$/.test(deviceId) ||
      deviceName.length > 120 || deviceModel.length > 120 || platform.length > 40) {
    return res.status(400).json({ error: "Provide valid device identification." });
  }
  const hasLocation = latitude !== null && latitude !== undefined;
  if (hasLocation && (typeof latitude !== "number" || !Number.isFinite(latitude) ||
      typeof longitude !== "number" || !Number.isFinite(longitude) ||
      latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180)) {
    return res.status(400).json({ error: "Provide a valid latitude and longitude." });
  }
  if (!hasLocation && longitude !== null && longitude !== undefined) {
    return res.status(400).json({ error: "Longitude requires a latitude." });
  }
  if (accuracy !== null && accuracy !== undefined &&
      (typeof accuracy !== "number" || !Number.isFinite(accuracy) || accuracy < 0)) {
    return res.status(400).json({ error: "Accuracy must be a non-negative number." });
  }
  if (typeof batteryLevel !== "number" || !Number.isInteger(batteryLevel) ||
      batteryLevel < 0 || batteryLevel > 100) {
    return res.status(400).json({ error: "Battery level must be an integer from 0 to 100." });
  }
  const values = [req.currentUser.id, req.currentUser.family_id, hasLocation ? latitude : null,
    hasLocation ? longitude : null, hasLocation ? accuracy ?? null : null, batteryLevel,
    deviceId, deviceName || null, deviceModel || null, platform || null];
  const client = await pool.connect();
  let updatedAt;
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `INSERT INTO device_statuses (
         user_id, family_id, latitude, longitude, accuracy, battery_level, location_at, updated_at
         , device_id, device_name, device_model, platform
       ) VALUES ($1, $2, $3, $4, $5, $6,
         CASE WHEN $3::double precision IS NULL THEN NULL ELSE NOW() END, NOW(),
         $7, $8, $9, $10)
       ON CONFLICT (user_id, family_id, device_id) DO UPDATE SET
         latitude = EXCLUDED.latitude,
         longitude = EXCLUDED.longitude,
         accuracy = EXCLUDED.accuracy,
         battery_level = EXCLUDED.battery_level,
         device_name = EXCLUDED.device_name,
         device_model = EXCLUDED.device_model,
         platform = EXCLUDED.platform,
         location_at = EXCLUDED.location_at,
         updated_at = NOW()
       RETURNING updated_at`,
      values
    );
    updatedAt = result.rows[0].updated_at;
    await client.query(
      `INSERT INTO device_status_history (
         user_id, family_id, latitude, longitude, accuracy, battery_level, location_at
         , device_id, device_name, device_model, platform
       ) VALUES ($1, $2, $3, $4, $5, $6,
         CASE WHEN $3::double precision IS NULL THEN NULL ELSE NOW() END,
         $7, $8, $9, $10)`,
      values
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  res.json({ ok: true, updatedAt });
}));

app.get("/api/family/device-status", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary sessions cannot view device status." });
  }
  const result = await pool.query(
    `SELECT u.id, u.display_name, u.avatar_url, d.device_id, d.device_name, d.device_model, d.platform,
            d.latitude, d.longitude, d.accuracy, d.battery_level, d.location_at, d.updated_at
     FROM family_memberships m JOIN users u ON u.id = m.user_id
     LEFT JOIN device_statuses d ON d.user_id = u.id AND d.family_id = m.family_id
     WHERE m.family_id = $1 AND u.is_active
     ORDER BY u.display_name, u.id, d.updated_at DESC NULLS LAST`,
    [req.currentUser.family_id]
  );
  res.json({ statuses: result.rows.map((row) => ({
    id: String(row.id),
    displayName: row.display_name,
    avatarUrl: row.avatar_url,
    deviceId: row.device_id,
    deviceName: row.device_name,
    deviceModel: row.device_model,
    platform: row.platform,
    latitude: row.latitude,
    longitude: row.longitude,
    accuracy: row.accuracy,
    batteryLevel: row.battery_level,
    locationAt: row.location_at,
    updatedAt: row.updated_at
  })) });
}));

app.get("/api/admin/device-status", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT u.id, u.display_name, u.avatar_url, d.device_id, d.device_name, d.device_model, d.platform,
            d.latitude, d.longitude, d.accuracy, d.battery_level, d.location_at, d.updated_at
     FROM family_memberships m JOIN users u ON u.id = m.user_id
     LEFT JOIN device_statuses d ON d.user_id = u.id AND d.family_id = m.family_id
     WHERE m.family_id = $1 AND u.is_active
     ORDER BY d.updated_at DESC NULLS LAST, u.display_name, u.id, d.device_id`,
    [req.currentUser.family_id]
  );
  res.json({ statuses: result.rows.map((row) => ({
    id: String(row.id),
    displayName: row.display_name,
    avatarUrl: row.avatar_url,
    deviceId: row.device_id,
    deviceName: row.device_name,
    deviceModel: row.device_model,
    platform: row.platform,
    latitude: row.latitude,
    longitude: row.longitude,
    accuracy: row.accuracy,
    batteryLevel: row.battery_level,
    locationAt: row.location_at,
    updatedAt: row.updated_at
  })) });
}));

app.get("/api/admin/device-status/:userId/history", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const userId = String(req.params.userId);
  if (!/^\d+$/.test(userId)) return res.status(400).json({ error: "Invalid family member." });
  const member = await pool.query(
    `SELECT 1 FROM family_memberships m JOIN users u ON u.id = m.user_id
     WHERE m.family_id = $1 AND m.user_id = $2 AND u.is_active`,
    [req.currentUser.family_id, userId]
  );
  if (member.rowCount === 0) return res.status(404).json({ error: "Family member not found." });
  const result = await pool.query(
    `SELECT device_id, device_name, device_model, platform, latitude, longitude, accuracy,
            battery_level, location_at, reported_at
     FROM device_status_history
     WHERE family_id = $1 AND user_id = $2 AND reported_at >= NOW() - INTERVAL '3 days'
     ORDER BY reported_at DESC`,
    [req.currentUser.family_id, userId]
  );
  res.json({ history: result.rows.map((row) => ({
    deviceId: row.device_id,
    deviceName: row.device_name,
    deviceModel: row.device_model,
    platform: row.platform,
    latitude: row.latitude,
    longitude: row.longitude,
    accuracy: row.accuracy,
    batteryLevel: row.battery_level,
    locationAt: row.location_at,
    reportedAt: row.reported_at
  })) });
}));

app.get("/api/family/device-status/:userId/history", requireUser, asyncRoute(async (req, res) => {
  if (req.session.familyCode) {
    return res.status(403).json({ error: "Temporary sessions cannot view device history." });
  }
  const userId = String(req.params.userId);
  if (!/^\d+$/.test(userId)) return res.status(400).json({ error: "Invalid family member." });
  const member = await pool.query(
    `SELECT u.id, u.display_name, u.avatar_url
     FROM family_memberships m JOIN users u ON u.id = m.user_id
     WHERE m.family_id = $1 AND m.user_id = $2 AND u.is_active`,
    [req.currentUser.family_id, userId]
  );
  if (member.rowCount === 0) return res.status(404).json({ error: "Family member not found." });
  const history = await pool.query(
    `SELECT device_id, device_name, device_model, platform, latitude, longitude, accuracy,
            battery_level, location_at, reported_at
     FROM device_status_history
     WHERE family_id = $1 AND user_id = $2 AND reported_at >= NOW() - INTERVAL '3 days'
     ORDER BY reported_at DESC`,
    [req.currentUser.family_id, userId]
  );
  res.json({
    user: {
      id: String(member.rows[0].id),
      displayName: member.rows[0].display_name,
      avatarUrl: member.rows[0].avatar_url
    },
    history: history.rows.map((row) => ({
      deviceId: row.device_id,
      deviceName: row.device_name,
      deviceModel: row.device_model,
      platform: row.platform,
      latitude: row.latitude,
      longitude: row.longitude,
      accuracy: row.accuracy,
      batteryLevel: row.battery_level,
      locationAt: row.location_at,
      reportedAt: row.reported_at
    }))
  });
}));

app.get("/api/admin/audit-logs", requireUser, requireAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT a.id, a.action, a.ip_address, a.details, a.created_at, u.email
     FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
     ${req.currentUser.is_super_admin
       ? ""
       : "WHERE a.family_id = $1"}
     ORDER BY a.created_at DESC LIMIT 200`,
    req.currentUser.is_super_admin ? [] : [req.currentUser.family_id]
  );
  res.json({ logs: result.rows.map((row) => ({
    id: String(row.id), action: row.action, ipAddress: row.ip_address,
    details: row.details, createdAt: row.created_at, email: row.email
  })) });
}));

app.use("/api", (_req, res) => res.status(404).json({ error: "Not found." }));

app.get("/{*path}", (_req, res) => {
  res.sendFile(path.join(__dirname, "..", "public", "index.html"));
});

app.use((error, req, res, _next) => {
  console.error(error);
  if (
    error instanceof multer.MulterError ||
    /Only JPEG, PNG, WebP, or GIF images are allowed|not a valid supported image/.test(error?.message ?? "")
  ) {
    return res.status(400).json({ error: error.message });
  }
  if (error?.command === "MAIL FROM" && error?.responseCode === 452) {
    return res.status(503).json({
      error: "The mail server is temporarily unable to send invitations because its storage is unavailable. The user was not created; try again after the mail server storage is resolved."
    });
  }
  if (error?.code === "22007" || error?.code === "22P02") {
    return res.status(400).json({ error: "Invalid request value." });
  }
  res.status(500).json({ error: "An unexpected error occurred." });
});

const io = new Server(server);
io.engine.use(sessionMiddleware);
io.use((socket, next) => {
  if (!socket.request.session?.userId && !socket.request.session?.guestId) return next(new Error("Authentication required"));
  sessionUser(socket.request.session).then((user) => {
    if (!user?.is_active) return next(new Error("Session expired or invalid"));
    next();
  }).catch((error) => {
    console.error("Unable to authenticate socket:", error);
    next(new Error("Unable to authenticate"));
  });
});

async function socketUser(socket) {
  await new Promise((resolve, reject) => {
    socket.request.session.reload((error) => error ? reject(error) : resolve());
  });
  const user = await sessionUser(socket.request.session);
  if (!user?.is_active) return null;
  return user;
}

function socketIp(socket) {
  const headerValue = config.trustProxy
    ? socket.handshake.headers[config.clientIpHeader]
    : null;
  const forwarded = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  const chain = forwarded ? String(forwarded).split(",").map((item) => item.trim()) : [];
  return normalizeIp(chain.length ? chain[chain.length - 1] : socket.handshake.address);
}

function normalizeIp(value) {
  return String(value ?? "").trim().replace(/^::ffff:/, "") || null;
}

function containsHyperlink(value) {
  return /\b(?:https?:\/\/|ftp:\/\/|mailto:|www\.)\S+/i.test(value)
    || /\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s]*)?/i.test(value);
}

io.on("connection", (socket) => {
  if (socket.request.session.familyCode) {
    const remaining = new Date(socket.request.session.familyCodeExpiresAt).getTime() - Date.now();
    const expiration = setTimeout(() => socket.disconnect(true), Math.max(0, remaining));
    socket.once("disconnect", () => clearTimeout(expiration));
  }
  socket.on("room:join", async (roomId) => {
    try {
      const normalizedId = String(roomId ?? "");
      if (!/^\d+$/.test(normalizedId)) return;
      const user = await socketUser(socket);
      if (!user) return socket.disconnect(true);
      const room = await pool.query(
        "SELECT id FROM rooms WHERE id = $1 AND family_id = $2 AND ($3 = FALSE OR name = 'Sala')",
        [normalizedId, user.family_id, Boolean(socket.request.session.familyCode)]
      );
      if (room.rowCount === 0) return;
      for (const joinedRoom of socket.rooms) {
        if (joinedRoom !== socket.id) socket.leave(joinedRoom);
      }
      socket.join(`room:${normalizedId}`);
    } catch (error) {
      console.error("Unable to join chatroom:", error);
    }
  });

  socket.on("message:send", async ({ roomId, body, imageUrl } = {}, callback = () => {}) => {
    try {
      const normalizedId = String(roomId ?? "");
      if (!socket.rooms.has(`room:${normalizedId}`)) {
        return callback({ error: "Join this room before sending a message." });
      }
      const user = await socketUser(socket);
      if (!user) return socket.disconnect(true);
      const result = await saveChatMessage({
        roomId: normalizedId, body, imageUrl, user,
        familyCode: socket.request.session.familyCode,
        ipAddress: socketIp(socket)
      });
      if (result.error) return callback({ error: result.error });
      io.to(`room:${normalizedId}`).emit("message:new", result.message);
      callback({ ok: true });
    } catch (error) {
      console.error("Unable to save chat message:", error);
      callback({ error: "Unable to send message." });
    }
  });
});

let digestRunning = false;
async function sendPendingFamilyDigests() {
  if (digestRunning) return;
  if (!config.emailNotificationsEnabled) return;
  digestRunning = true;
  try {
    const families = await pool.query(
      `SELECT f.id, f.name, COALESCE(d.last_message_id, 0) AS last_message_id
       FROM families f
       LEFT JOIN family_digest_state d ON d.family_id = f.id`
    );
    for (const family of families.rows) {
      let batch = await pool.query("SELECT start_message_id, last_message_id FROM family_digest_batches WHERE family_id = $1", [family.id]);
      if (batch.rowCount === 0) {
        const messages = await pool.query(
          `SELECT MAX(m.id) AS last_message_id
           FROM messages m JOIN rooms r ON r.id = m.room_id
           WHERE r.family_id = $1 AND m.id > $2`,
          [family.id, family.last_message_id]
        );
        if (messages.rows[0].last_message_id === null) continue;
        const client = await pool.connect();
        try {
          await client.query("BEGIN");
          const currentFamily = await client.query("SELECT id FROM families WHERE id = $1 FOR KEY SHARE", [family.id]);
          if (!currentFamily.rowCount) {
            await client.query("ROLLBACK");
            continue;
          }
          const created = await client.query(
            `INSERT INTO family_digest_batches (family_id, start_message_id, last_message_id)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING family_id`,
            [family.id, family.last_message_id, messages.rows[0].last_message_id]
          );
          if (created.rowCount) {
            await client.query(
              `INSERT INTO family_digest_recipients (family_id, user_id)
               SELECT $1, u.id FROM users u JOIN family_memberships m ON m.user_id = u.id
               WHERE m.family_id = $1 AND u.is_active`,
              [family.id]
            );
          }
          await client.query("COMMIT");
        } catch (error) {
          await client.query("ROLLBACK");
          throw error;
        } finally {
          client.release();
        }
        batch = await pool.query("SELECT start_message_id, last_message_id FROM family_digest_batches WHERE family_id = $1", [family.id]);
      }
      if (!batch.rowCount) continue;
      const recipients = await pool.query(
        `SELECT u.id, u.email FROM family_digest_recipients d
         JOIN users u ON u.id = d.user_id
         JOIN family_memberships m ON m.user_id = u.id AND m.family_id = d.family_id
         WHERE d.family_id = $1 AND d.delivered_at IS NULL AND u.is_active ORDER BY u.id`,
        [family.id]
      );
      const messages = await pool.query(
        `SELECT m.body, r.id AS room_id, r.name AS room_name,
                COALESCE(m.guest_name, u.display_name) AS display_name, (m.guest_id IS NOT NULL) AS is_guest
         FROM messages m JOIN rooms r ON r.id = m.room_id LEFT JOIN users u ON u.id = m.user_id
         WHERE r.family_id = $1 AND m.id > $2 AND m.id <= $3 ORDER BY m.id`,
        [family.id, batch.rows[0].start_message_id, batch.rows[0].last_message_id]
      );
      if (recipients.rowCount && messages.rowCount) {
        const rooms = [];
        for (const message of messages.rows) {
          let room = rooms.find((candidate) => candidate.id === String(message.room_id));
          if (!room) {
            room = { id: String(message.room_id), name: message.room_name, messages: [] };
            rooms.push(room);
          }
          room.messages.push({ body: message.body, displayName: message.display_name, isGuest: message.is_guest });
        }
        try {
          const result = await sendFamilyDigest(recipients.rows.map((row) => row.email), family.name, rooms);
          const accepted = new Set(result.accepted.map((address) => String(address).toLowerCase()));
          const deliveredIds = recipients.rows.filter((row) => accepted.has(row.email.toLowerCase())).map((row) => row.id);
          if (deliveredIds.length) {
            await pool.query(
              `UPDATE family_digest_recipients SET delivered_at = NOW()
               WHERE family_id = $1 AND user_id = ANY($2::bigint[])`,
              [family.id, deliveredIds]
            );
          }
          if (deliveredIds.length !== recipients.rowCount) {
            console.error(`Family digest ${family.id}: ${recipients.rowCount - deliveredIds.length} recipient(s) were not accepted; retrying.`);
            continue;
          }
        } catch (error) {
          console.error(`Family digest ${family.id} email failed:`, error);
          continue;
        }
      }
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const currentFamily = await client.query("SELECT id FROM families WHERE id = $1 FOR KEY SHARE", [family.id]);
        if (!currentFamily.rowCount) {
          await client.query("ROLLBACK");
          continue;
        }
        await client.query(
          `INSERT INTO family_digest_state (family_id, last_message_id) VALUES ($1, $2)
           ON CONFLICT (family_id) DO UPDATE
           SET last_message_id = EXCLUDED.last_message_id, updated_at = NOW()`,
          [family.id, batch.rows[0].last_message_id]
        );
        await client.query("DELETE FROM family_digest_batches WHERE family_id = $1", [family.id]);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    }
  } catch (error) {
    console.error("Unable to send pending family chat digests:", error);
  } finally {
    digestRunning = false;
  }
}

await initializeDatabase();
await cleanupDeletedUploads();
const uploadCleanupTimer = setInterval(() => {
  cleanupDeletedUploads().catch((error) => console.error("Unable to process queued upload deletions:", error));
}, 5 * 60 * 1000);
uploadCleanupTimer.unref();
const digestTimer = setInterval(sendPendingFamilyDigests, config.digestIntervalMs);
digestTimer.unref();
server.listen(config.port, "0.0.0.0", () => {
  console.log(`Family Comms listening on port ${config.port}`);
  console.log(`Initial administrator email: ${config.adminEmail}`);
});

async function shutdown() {
  clearInterval(digestTimer);
  io.close();
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
