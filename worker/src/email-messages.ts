// Every email the app sends, in one place. Words only: the design is in email.ts.
// Rules: say what happened in the title, one job per email, and end with what to do when it was not you.
import type { EmailContent } from "./email.js";

const when = (ms = Date.now()) =>
  new Date(ms).toLocaleString("en-GB", { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC";
const NOT_ME = "Not you? Ignore this email and nothing happens.";
export type AddressKind = "sign-in email" | "recovery email";

export const inviteEmail = (from: string, url: string, expiresAt: number): EmailContent => ({
  look: "welcome",
  subject: `${from} invited you to NoOops`,
  preview: "Your invite is ready. It works for one person.",
  title: "You are invited to NoOops",
  intro: `${from} sent you this. NoOops keeps your API keys in an encrypted vault. Your apps and AI tools use them without seeing them.`,
  points: ["Keys stay out of your project files", "You choose which tool can use which key", "One click switches a tool off"],
  button: { label: "Accept the invite", url },
  note: `The invite works once, until ${new Date(expiresAt * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}. Do not know this person? Ignore this email. You are not on any list.`,
});

export const signUpCodeEmail = (code: string): EmailContent => ({
  look: "welcome",
  subject: `${code} is your NoOops code`,
  preview: "Type it on the sign-up page to continue.",
  title: "Welcome to NoOops",
  intro: "Type this code on the sign-up page to confirm your email.",
  code,
  note: `The code works for 15 minutes. ${NOT_ME}`,
});

export const newCodeEmail = (code: string): EmailContent => ({
  look: "action",
  icon: "mail",
  subject: `${code} is your new NoOops code`,
  preview: "It replaces the code we sent before.",
  title: "Here is your new code",
  intro: "Type it on the sign-up page. The code we sent before no longer works.",
  code,
  note: `The code works for 15 minutes. ${NOT_ME}`,
});

export const resetPasswordEmail = (account: string, url: string): EmailContent => ({
  look: "action",
  icon: "key",
  subject: "Reset your NoOops password",
  preview: "The link works once, for 15 minutes.",
  title: "Choose a new password",
  intro: "Someone, hopefully you, asked to reset the password of this account.",
  facts: [["Account", account]],
  button: { label: "Choose a new password", url },
  note: "The link works once, for 15 minutes. Not you? Ignore this email. Your password stays the same.",
});

export const confirmAddressEmail = (kind: AddressKind, address: string, code: string): EmailContent => ({
  look: "action",
  icon: "mail",
  subject: `${code} is your NoOops code`,
  preview: `Confirm your new ${kind}.`,
  title: `Confirm your new ${kind}`,
  intro: "Type this code in NoOops, under Settings.",
  code,
  facts: [["New address", address]],
  note: `The code works for 15 minutes. ${NOT_ME}`,
});

/** The links an alert may need. "from" is the browser that made the change, from browserName(). */
export interface AlertContext { origin: string; from: string }
const facts = (label: string, ctx: AlertContext): [string, string][] => [[label, when()], ["From", ctx.from]];
const checkAccount = (ctx: AlertContext) => ({ label: "Check my account", url: new URL("/app", ctx.origin).toString() });
const resetPassword = (ctx: AlertContext) => ({ label: "Reset my password", url: new URL("/forgot-password", ctx.origin).toString() });

export const addressChangeAlert = (kind: AddressKind, address: string, ctx: AlertContext): EmailContent => ({
  look: "alert",
  subject: `Security notice: someone is changing your ${kind}`,
  preview: "If this was you, there is nothing to do here.",
  title: `Your ${kind} is about to change`,
  intro: "It changes once the code we sent to the new address is typed in.",
  facts: [["New address", address], ...facts("Asked on", ctx)],
  button: checkAccount(ctx),
  note: "Was it you? Then you are done here. If not, change your password now and choose “Sign out everywhere” in Settings.",
});

export const passkeyAlert = (change: "added" | "removed", name: string, ctx: AlertContext): EmailContent => ({
  look: "alert",
  subject: `Security notice: passkey ${change}`,
  preview: "If this was you, there is nothing to do.",
  title: `A passkey was ${change}`,
  intro: change === "added" ? "It can now sign in to your NoOops account." : "It can no longer sign in to your NoOops account.",
  facts: [["Passkey", name], ...facts(change === "added" ? "Added on" : "Removed on", ctx)],
  button: checkAccount(ctx),
  note: "Was it you? Then you are done here. If not, change your password now and remove passkeys you do not know in Settings.",
});

export const passwordAlert = (how: "changed" | "reset", ctx: AlertContext): EmailContent => ({
  look: "alert",
  subject: "Security notice: password changed",
  preview: "If this was you, there is nothing to do.",
  title: "Your password was changed",
  intro: how === "reset" ? "It was changed with a reset link. Every browser was signed out." : "It was changed in Settings. All other browsers were signed out.",
  facts: facts("Changed on", ctx),
  button: resetPassword(ctx),
  note: "Was it you? Then you are done here. If not, reset your password now, then remove passkeys you do not know in Settings.",
});

export const authenticatorAlert = (ctx: AlertContext): EmailContent => ({
  look: "alert",
  subject: "Security notice: authenticator app replaced",
  preview: "If this was you, there is nothing to do.",
  title: "Your authenticator app was replaced",
  intro: "Codes from the old one no longer work. All other browsers were signed out.",
  facts: facts("Replaced on", ctx),
  button: resetPassword(ctx),
  note: "Was it you? Then you are done here. If not, reset your password now, sign in with a recovery code, and set up your authenticator app again in Settings.",
});

export const recoveryCodesAlert = (ctx: AlertContext): EmailContent => ({
  look: "alert",
  subject: "Security notice: new recovery codes",
  preview: "If this was you, there is nothing to do.",
  title: "New recovery codes were made",
  intro: "The old codes no longer work.",
  facts: facts("Made on", ctx),
  button: checkAccount(ctx),
  note: "Was it you? Then save the new codes and you are done. If not, change your password now, then get new codes in Settings.",
});
