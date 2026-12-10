import nodemailer from "nodemailer";
import { config } from "./config.js";

export const mailer = nodemailer.createTransport({
  host: config.smtp.host,
  port: config.smtp.port,
  secure: config.smtp.secure,
  ...(config.smtp.user ? { auth: { user: config.smtp.user, pass: config.smtp.pass } } : {})
});

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export async function sendInvitation(email, displayName, token) {
  if (!config.emailNotificationsEnabled) {
    throw new Error("Email notifications are disabled; enable them before inviting users.");
  }
  const inviteUrl = `${config.appUrl}/?invite=${encodeURIComponent(token)}`;
  await mailer.sendMail({
    from: config.mailFrom,
    to: email,
    subject: "Your Family Comms invitation",
    text: `Hello ${displayName},\n\nYou have been invited to Family Comms. Set your password here:\n${inviteUrl}\n\nThis link expires in 7 days.`,
    html: `<p>Hello ${escapeHtml(displayName)},</p><p>You have been invited to Family Comms.</p><p><a href="${escapeHtml(inviteUrl)}">Set your password</a></p><p>This link expires in 7 days.</p>`
  });
}

export async function notifyRoomCreated(users, room) {
  if (!config.emailNotificationsEnabled) return [];
  return Promise.allSettled(
    users.map((user) =>
      mailer.sendMail({
        from: config.mailFrom,
        to: user.email,
        subject: `New chatroom: ${room.name}`,
        text: `A new Family Comms chatroom named "${room.name}" has been created.\n\n${config.appUrl}/`
      })
    )
  );
}

export async function sendPasswordReset(email, displayName, token) {
  if (!config.emailNotificationsEnabled) {
    throw new Error("Email notifications are disabled; password reset emails cannot be sent.");
  }
  const resetUrl = `${config.appUrl}/?reset=${encodeURIComponent(token)}`;
  await mailer.sendMail({
    from: config.mailFrom,
    to: email,
    subject: "Reset your Family Comms password",
    text: `Hello ${displayName},\n\nA password reset was requested for your account. Set a new password here:\n${resetUrl}\n\nThis link expires in one hour. If you did not request it, you can ignore this email.`,
    html: `<p>Hello ${escapeHtml(displayName)},</p><p>A password reset was requested for your account.</p><p><a href="${escapeHtml(resetUrl)}">Reset your password</a></p><p>This link expires in one hour. If you did not request it, you can ignore this email.</p>`
  });
}

export async function sendFamilyDigest(email, displayName, familyName, rooms) {
  if (!config.emailNotificationsEnabled) return;
  const textSections = rooms.map((room) => {
    const messages = room.messages.map((message) =>
      `- ${message.displayName}: ${message.body || "[Image]"}`
    ).join("\n");
    return `${room.name}\n${messages}\n${config.appUrl}/?room=${encodeURIComponent(room.id)}`;
  }).join("\n\n");
  const htmlSections = rooms.map((room) => {
    const messages = room.messages.map((message) =>
      `<li><strong>${escapeHtml(message.displayName)}:</strong> ${escapeHtml(message.body || "[Image]")}</li>`
    ).join("");
    const roomUrl = `${config.appUrl}/?room=${encodeURIComponent(room.id)}`;
    return `<h3>${escapeHtml(room.name)}</h3><ul>${messages}</ul><p><a href="${escapeHtml(roomUrl)}">Open ${escapeHtml(room.name)}</a></p>`;
  }).join("");
  await mailer.sendMail({
    from: config.mailFrom,
    to: email,
    subject: `${familyName}: new family chat messages`,
    text: `Hello ${displayName},\n\n${textSections}`,
    html: `<p>Hello ${escapeHtml(displayName)},</p>${htmlSections}`
  });
}
