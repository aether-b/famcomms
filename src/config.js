import "dotenv/config";

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  appUrl: (process.env.APP_URL ?? "http://localhost:3000").replace(/\/$/, ""),
  databaseUrl: process.env.DATABASE_URL ?? (
    `postgres://${encodeURIComponent(required("POSTGRES_USER"))}:` +
    `${encodeURIComponent(required("POSTGRES_PASSWORD"))}@${required("POSTGRES_HOST")}:5432/` +
    `${encodeURIComponent(required("POSTGRES_DB"))}`
  ),
  sessionSecret: required("SESSION_SECRET"),
  cookieSecure: process.env.COOKIE_SECURE === "auto"
    ? "auto"
    : process.env.COOKIE_SECURE === "true",
  adminEmail: required("INITIAL_ADMIN_EMAIL"),
  adminPassword: required("INITIAL_ADMIN_PASSWORD"),
  smtp: {
    host: process.env.SMTP_HOST ?? "localhost",
    port: Number(process.env.SMTP_PORT ?? 1025),
    secure: process.env.SMTP_SECURE === "true",
    user: process.env.SMTP_USER ?? "",
    pass: process.env.SMTP_PASS ?? ""
  },
  mailFrom: process.env.MAIL_FROM ?? "Family Comms <no-reply@example.com>",
  emailNotificationsEnabled: process.env.EMAIL_NOTIFICATIONS_ENABLED !== "false",
  digestIntervalMs: Number(process.env.DIGEST_INTERVAL_MS ?? 5 * 60 * 1000),
  trustProxy: process.env.TRUST_PROXY === "true",
  clientIpHeader: (process.env.CLIENT_IP_HEADER ?? "x-forwarded-for").toLowerCase()
};
