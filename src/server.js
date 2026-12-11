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
  notifyRoomCreated, sendFamilyDigest, sendInvitation, sendPasswordReset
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
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 180, standardHeaders: "draft-8" });
app.use("/api", apiLimiter);

function getIp(req) {
  return normalizeIp(req.ip);
}

async function sessionUser(session) {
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
    if (!req.session.userId) return res.status(401).json({ error: "Please sign in." });
    if (req.session.familyCode && new Date(req.session.familyCodeExpiresAt).getTime() <= Date.now()) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: "This temporary family session has expired." });
    }
    const user = await sessionUser(req.session);
    if (!user?.is_active) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: "Your account is no longer active." });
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

app.post("/api/profile/avatar", requireUser, upload.single("image"), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Choose an image to upload." });
  const uploaded = await saveImageUpload(req, "avatar", req.file);
  await pool.query(
    "UPDATE users SET avatar_url = $1 WHERE id = $2",
    [uploaded.url, req.currentUser.id]
  );
  await audit(req, "avatar_updated", { uploadId: uploaded.id });
  res.status(201).json({ avatarUrl: uploaded.url });
}));

app.post("/api/rooms/:roomId/uploads", requireUser, upload.single("image"), asyncRoute(async (req, res) => {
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
     WHERE id = $1 AND (family_id = $2 OR
       (kind = 'avatar' AND EXISTS (
         SELECT 1 FROM family_memberships m WHERE m.user_id = uploads.user_id AND m.family_id = $2
       )))`,
    [uploadId, req.currentUser.family_id]
  );
  if (result.rowCount === 0) return res.status(404).json({ error: "Image not found." });
  res.type("webp").sendFile(path.join(uploadsDirectory, result.rows[0].file_name));
}));

app.get("/api/session", asyncRoute(async (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  if (req.session.familyCode && new Date(req.session.familyCodeExpiresAt).getTime() <= Date.now()) {
    req.session.destroy(() => {});
    return res.json({ user: null });
  }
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

app.post("/api/family-code/identities", familyCodeLimiter, asyncRoute(async (req, res) => {
  const code = String(req.body.code ?? "").trim().toLocaleLowerCase();
  const familyName = String(req.body.familyName ?? "").trim();
  if (code.trim().length < 12 || code.trim().length > 256) {
    return res.status(400).json({ error: "Family code must contain at least 12 characters." });
  }
  const family = await findFamilyByNameAndCode(familyName, code);
  if (!family) {
    await new Promise((resolve) => setTimeout(resolve, 250));
    return res.status(401).json({ error: "Family and code do not match." });
  }
  const users = await pool.query(
    `SELECT u.id, u.display_name FROM users u
     JOIN family_memberships m ON m.user_id = u.id
     WHERE m.family_id = $1 AND u.is_active ORDER BY u.display_name`,
    [family.id]
  );
  res.json({
    family: { id: String(family.id), name: family.name },
    identities: users.rows.map((user) => ({
      id: String(user.id), displayName: user.display_name
    }))
  });
}));

app.post("/api/family-code/login", familyCodeLimiter, asyncRoute(async (req, res) => {
  const code = String(req.body.code ?? "").trim().toLocaleLowerCase();
  const familyName = String(req.body.familyName ?? "").trim();
  const identityId = String(req.body.identityId ?? "");
  if (code.trim().length < 12 || code.trim().length > 256) {
    return res.status(400).json({ error: "Family code must contain at least 12 characters." });
  }
  const family = await findFamilyByNameAndCode(familyName, code);
  if (!family || !/^\d+$/.test(identityId)) {
    return res.status(401).json({ error: "Family, code, or identity is invalid." });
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
  const identity = await pool.query(
    `SELECT u.id, u.email, u.display_name, u.is_active, m.family_id, u.avatar_url, f.name AS family_name
     FROM users u JOIN family_memberships m ON m.user_id = u.id
     JOIN families f ON f.id = m.family_id
     WHERE u.id = $1 AND m.family_id = $2 AND u.is_active`,
    [identityId, family.id]
  );
  if (identity.rowCount === 0) {
    return res.status(401).json({ error: "Invalid family code or identity." });
  }
  const user = identity.rows[0];
  const expiresAt = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  req.session.regenerate((error) => {
    if (error) return res.status(500).json({ error: "Unable to create a temporary session." });
    req.session.cookie.maxAge = 2 * 60 * 60 * 1000;
    req.session.userId = String(user.id);
    req.session.familyId = String(user.family_id);
    req.session.familyCode = true;
    req.session.familyCodeExpiresAt = expiresAt;
    req.session.isAdmin = false;
    req.session.isSuperAdmin = false;
    req.session.save(async (saveError) => {
      if (saveError) return res.status(500).json({ error: "Unable to create a temporary session." });
      await audit(req, "family_code_login", {
        familyId: String(user.family_id), temporaryUntil: expiresAt
      }, user.id);
      res.json({
        user: {
          ...publicUser({ ...user, is_admin: false, is_super_admin: false }),
          isFamilyCode: true,
          familyCodeExpiresAt: expiresAt
        }
      });
    });
  });
}));

app.post("/api/logout", requireUser, asyncRoute(async (req, res) => {
  const userId = req.session.userId;
  await audit(req, "logout", {}, userId);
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
            u.id AS user_id, u.display_name, u.avatar_url
     FROM messages m
     JOIN users u ON u.id = m.user_id
     JOIN rooms r ON r.id = m.room_id AND r.family_id = $2
       AND ($3 = FALSE OR r.name = 'Sala')
     WHERE m.room_id = $1 AND ($4 = '' OR m.id < $4::bigint)
       AND ($5 = '' OR POSITION(lower($5) IN lower(m.body)) > 0)
     ORDER BY m.id DESC LIMIT 31`,
    [req.params.roomId, req.currentUser.family_id, Boolean(req.session.familyCode), beforeId, search]
  );
  const hasMore = result.rows.length > 30;
  const rows = result.rows.slice(0, 30).reverse();
  res.json({ messages: rows.map((row) => ({
    id: String(row.id),
    body: row.body,
    imageUrl: row.image_url,
    ipAddress: row.ip_address,
    createdAt: row.created_at,
    userId: String(row.user_id),
    displayName: row.display_name,
    avatarUrl: row.avatar_url
  })), nextCursor: hasMore ? String(rows[0].id) : null });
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
  if (!socket.request.session?.userId) return next(new Error("Authentication required"));
  if (
    socket.request.session.familyCode &&
    new Date(socket.request.session.familyCodeExpiresAt).getTime() <= Date.now()
  ) return next(new Error("Temporary session expired"));
  next();
});

async function socketUser(socket) {
  if (
    socket.request.session?.familyCode &&
    new Date(socket.request.session.familyCodeExpiresAt).getTime() <= Date.now()
  ) return null;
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
      const normalizedBody = String(body ?? "").trim();
      const normalizedId = String(roomId ?? "");
      const uploadMatch = /^\/api\/uploads\/([0-9a-f-]{36})$/i.exec(String(imageUrl ?? ""));
      if (!/^\d+$/.test(normalizedId) || (!normalizedBody && !uploadMatch) || normalizedBody.length > 4000) {
        return callback({ error: "Message must contain text or an image, with at most 4,000 characters." });
      }
      if (!socket.rooms.has(`room:${normalizedId}`)) {
        return callback({ error: "Join this room before sending a message." });
      }
      const user = await socketUser(socket);
      if (!user) return socket.disconnect(true);
      const room = await pool.query(
        "SELECT name FROM rooms WHERE id = $1 AND family_id = $2",
        [normalizedId, user.family_id]
      );
      if (room.rowCount === 0) return callback({ error: "Chatroom no longer exists." });
      if (room.rows[0].name === "Sala" && containsHyperlink(normalizedBody)) {
        return callback({ error: "Links are not allowed in Sala. Use plain text only." });
      }
      if (room.rows[0].name === "Sala" && uploadMatch) {
        return callback({ error: "Images are not allowed in Sala." });
      }
      let storedImageUrl = null;
      if (uploadMatch) {
        const image = await pool.query(
          `SELECT 1 FROM uploads
           WHERE id = $1 AND user_id = $2 AND family_id = $3 AND kind = 'message'`,
          [uploadMatch[1], user.id, user.family_id]
        );
        if (image.rowCount === 0) return callback({ error: "Image upload not found." });
        storedImageUrl = `/api/uploads/${uploadMatch[1]}`;
      }
      const result = await pool.query(
        `WITH inserted AS (
           INSERT INTO messages (room_id, user_id, body, image_url, ip_address)
           SELECT r.id, $2, $3, $7, $4 FROM rooms r
           WHERE r.id = $1 AND r.family_id = $5 AND ($6 = FALSE OR r.name = 'Sala')
           RETURNING id, body, image_url, ip_address, created_at, user_id
         ), audited AS (
           INSERT INTO audit_logs (user_id, family_id, action, ip_address, details)
           SELECT user_id, $5, 'message_sent', $4, jsonb_build_object('roomId', $1::text, 'messageId', id::text)
           FROM inserted
         )
         SELECT i.*, u.display_name, u.avatar_url FROM inserted i JOIN users u ON u.id = i.user_id`,
        [normalizedId, user.id, normalizedBody, socketIp(socket), user.family_id,
          Boolean(socket.request.session.familyCode), storedImageUrl]
      );
      if (result.rowCount === 0) return callback({ error: "Chatroom no longer exists." });
      const row = result.rows[0];
      const message = {
        id: String(row.id), body: row.body, imageUrl: row.image_url,
        ipAddress: row.ip_address, createdAt: row.created_at,
        userId: String(row.user_id), displayName: row.display_name,
        avatarUrl: row.avatar_url, roomId: normalizedId
      };
      io.to(`room:${normalizedId}`).emit("message:new", message);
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
      const messages = await pool.query(
        `SELECT m.id, m.body, m.created_at, r.id AS room_id, r.name AS room_name,
                u.display_name
         FROM messages m
         JOIN rooms r ON r.id = m.room_id
         JOIN users u ON u.id = m.user_id
         WHERE r.family_id = $1 AND m.id > $2
         ORDER BY m.id`,
        [family.id, family.last_message_id]
      );
      if (messages.rowCount === 0) continue;
      const recipients = await pool.query(
        `SELECT u.email, u.display_name FROM users u JOIN family_memberships m ON m.user_id = u.id
         WHERE m.family_id = $1 AND u.is_active ORDER BY u.id`,
        [family.id]
      );
      const rooms = [];
      for (const message of messages.rows) {
        let room = rooms.find((candidate) => candidate.id === String(message.room_id));
        if (!room) {
          room = {
            id: String(message.room_id), name: message.room_name, messages: []
          };
          rooms.push(room);
        }
        room.messages.push({
          body: message.body, displayName: message.display_name
        });
      }
      const deliveries = await Promise.allSettled(
        recipients.rows.map((recipient) =>
          sendFamilyDigest(recipient.email, recipient.display_name, family.name, rooms)
        )
      );
      const failures = deliveries.filter((delivery) => delivery.status === "rejected");
      if (failures.length > 0) {
        for (const failure of failures) console.error("Family digest email failed:", failure.reason);
        continue;
      }
      const lastMessageId = messages.rows[messages.rows.length - 1].id;
      await pool.query(
        `INSERT INTO family_digest_state (family_id, last_message_id)
         VALUES ($1, $2)
         ON CONFLICT (family_id) DO UPDATE
         SET last_message_id = EXCLUDED.last_message_id, updated_at = NOW()`,
        [family.id, lastMessageId]
      );
    }
  } catch (error) {
    console.error("Unable to send pending family chat digests:", error);
  } finally {
    digestRunning = false;
  }
}

await initializeDatabase();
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
