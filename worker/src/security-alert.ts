// Tells an account owner that a way to sign in changed: a notification in the app, and an email to the sign-in address.
// Call it after the change is saved. It never throws, so it cannot undo or hide the change itself.
import type { Env } from "./env.js";
import { renderEmail, sendNoOopsEmail, type EmailContent } from "./email.js";
import { createNotification } from "./notifications.js";

const EMAIL_RE = /^[^\s@<>"'/]+@[^\s@<>"'/]+\.[^\s@<>"'/]{2,}$/;

/** "Chrome on Windows". Only fixed words come out, so the header cannot put text of its own into an email. */
export function browserName(userAgent: string | null | undefined): string {
  const ua = userAgent ?? "";
  const browser = ([[/Edg/, "Edge"], [/OPR\//, "Opera"], [/Firefox\/|FxiOS/, "Firefox"], [/Chrome\/|CriOS/, "Chrome"], [/Safari\//, "Safari"]] as const).find(([re]) => re.test(ua))?.[1];
  const system = ([[/Android/, "Android"], [/iPhone/, "iPhone"], [/iPad/, "iPad"], [/Windows/, "Windows"], [/Mac OS/, "Mac"], [/Linux|CrOS/, "Linux"]] as const).find(([re]) => re.test(ua))?.[1];
  return browser && system ? `${browser} on ${system}` : browser ?? system ?? "Unknown browser";
}

export async function alertOwner(env: Env, owner: { id: string; email: string }, mail: EmailContent): Promise<void> {
  await createNotification(env.DB, { adminId: owner.id, kind: "security", severity: "warn", title: mail.title, body: `${mail.intro} ${mail.note}` });
  if (!env.RESEND_API_KEY || !EMAIL_RE.test(owner.email)) return;
  try {
    const { sent } = await sendNoOopsEmail(env, { to: owner.email, ...renderEmail(env.APP_ORIGIN, mail) });
    if (!sent) console.error("security email was not sent");
  } catch {
    console.error("security email was not sent");
  }
}
