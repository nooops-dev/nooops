import type { Env } from "./env.js";

export interface EmailPayload {
  to: string;
  subject: string;
  html: string;
  text: string;
  replyTo?: string;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function webUrl(raw: string): string {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.toString() : "";
  } catch {
    return "";
  }
}

/**
 * One frame, three looks:
 *  - welcome: the raccoon on top, centred. For people who are new.
 *  - action: small logo, icon beside the heading. Something the person just asked for.
 *  - alert: like action, with an amber icon, the facts in a table, and what to do.
 * All fields are plain text. HTML and the plain-text version are both made from them, so they cannot differ.
 */
export interface EmailContent {
  look: "welcome" | "action" | "alert";
  icon?: "mail" | "key";
  subject: string;
  /** Shown beside the subject in the inbox. */
  preview: string;
  title: string;
  intro: string;
  points?: string[];
  facts?: [label: string, value: string][];
  code?: string;
  button?: { label: string; url: string };
  note: string;
}

const BODY = "font-family:'Instrument Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const HEAD = "font-family:Alata,'Trebuchet MS','Segoe UI',Helvetica,Arial,sans-serif";
const MONO = "font-family:'Spline Sans Mono',SFMono-Regular,Consolas,Menlo,monospace";

/** Tables and inline styles, because mail apps ignore most other CSS. Images come from the server's own address. */
export function renderEmail(appOrigin: string, mail: EmailContent): { subject: string; html: string; text: string } {
  const e = escapeHtml;
  const origin = webUrl(appOrigin).replace(/\/+$/, "") || "https://app.nooops.dev";
  const host = new URL(origin).hostname;
  const link = mail.button ? webUrl(mail.button.url) : "";
  const welcome = mail.look === "welcome";
  const align = welcome ? "center" : "left";
  const icon = mail.look === "alert" ? "alert" : mail.icon ?? "mail";
  const p = (text: string, style: string) => `<p style="margin:0 0 24px;${BODY};font-size:16px;line-height:1.6;color:#A3ACB6;${style}">${e(text)}</p>`;

  const logo = welcome
    ? `<img src="${e(origin)}/email/logo.png" width="240" height="136" alt="NoOops" style="display:block;border:0;${HEAD};font-size:28px;color:#DAE3EE;">`
    : `<img src="${e(origin)}/email/mark.png" width="116" height="28" alt="NoOops" style="display:block;border:0;${HEAD};font-size:20px;color:#DAE3EE;">`;
  const title = welcome
    ? `<h1 style="margin:0 0 12px;${HEAD};font-size:26px;font-weight:400;line-height:1.3;color:#DAE3EE;">${e(mail.title)}</h1>`
    : `<table role="presentation" cellspacing="0" cellpadding="0" style="margin:0 0 12px;"><tr>
              <td valign="top" style="padding:2px 12px 0 0;"><img src="${e(origin)}/email/${icon}.png" width="28" height="28" alt="" style="display:block;border:0;"></td>
              <td><h1 style="margin:0;${HEAD};font-size:24px;font-weight:400;line-height:1.3;color:#DAE3EE;">${e(mail.title)}</h1></td>
            </tr></table>`;
  const code = mail.code
    ? `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 0 24px;"><tr><td align="center" bgcolor="#060F16" style="background-color:#060F16;border-radius:10px;padding:20px 8px;${MONO};font-size:34px;font-weight:600;line-height:1.2;letter-spacing:8px;color:#4BE277;">${e(mail.code)}</td></tr></table>`
    : "";
  const facts = mail.facts?.length
    ? `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 0 24px;border-top:1px solid #29313A;">${mail.facts.map(([label, value]) =>
        `<tr><td valign="top" width="88" style="padding:12px 16px 12px 0;border-bottom:1px solid #29313A;${BODY};font-size:14px;line-height:1.5;color:#A3ACB6;white-space:nowrap;">${e(label)}</td><td valign="top" style="padding:12px 0;border-bottom:1px solid #29313A;${BODY};font-size:14px;line-height:1.5;color:#DAE3EE;word-break:break-word;">${e(value)}</td></tr>`).join("")}</table>`
    : "";
  const points = mail.points?.length
    ? `<table role="presentation" align="center" cellspacing="0" cellpadding="0" style="margin:0 auto 16px;">${mail.points.map((point) =>
        `<tr><td valign="top" width="24" style="padding:0 0 10px;${BODY};font-size:15px;line-height:1.5;color:#4BE277;">&#10003;</td><td align="left" style="padding:0 0 10px;${BODY};font-size:15px;line-height:1.5;color:#DAE3EE;">${e(point)}</td></tr>`).join("")}</table>`
    : "";
  const button = mail.button && link
    ? `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 0 24px;"><tr><td align="center" bgcolor="#22C55E" style="background-color:#22C55E;border-radius:8px;"><a href="${e(link)}" style="display:block;padding:15px 24px;${BODY};font-size:16px;font-weight:600;line-height:1.25;color:#002B10;text-decoration:none;">${e(mail.button.label)}</a></td></tr></table>`
    : "";

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="color-scheme" content="dark">
    <title>${e(mail.subject)}</title>
  </head>
  <body style="margin:0;padding:0;background-color:#0B141C;">
    <div style="display:none;max-height:0;overflow:hidden;">${e(mail.preview)}</div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#0B141C" style="background-color:#0B141C;">
      <tr><td align="center" style="padding:40px 16px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;">
          <tr><td align="${align}" style="padding-bottom:${welcome ? 24 : 20}px;">${logo}</td></tr>
          <tr><td align="${align}" bgcolor="#141C24" style="background-color:#141C24;border:1px solid #29313A;border-radius:16px;padding:${welcome ? "36px 28px" : "28px"};">
            ${title}
            ${p(mail.intro, "")}
            ${code}${facts}${points}${button}
            <p style="margin:0;${BODY};font-size:14px;line-height:1.6;color:#A3ACB6;">${e(mail.note)}</p>
          </td></tr>
          <tr><td align="${align}" style="padding-top:20px;${BODY};font-size:13px;line-height:1.6;color:#A3ACB6;">Sent by NoOops at <a href="${e(origin)}/" style="color:#A3ACB6;text-decoration:underline;">${e(host)}</a></td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>`;

  const text = [
    mail.title, mail.intro, mail.code,
    mail.facts?.map(([label, value]) => `${label}: ${value}`).join("\n"),
    mail.points?.map((point) => `- ${point}`).join("\n"),
    link && `${mail.button!.label}: ${link}`,
    mail.note, `Sent by NoOops at ${host}`,
  ].filter(Boolean).join("\n\n");
  return { subject: mail.subject, html, text };
}

/**
 * Sends a transactional email via Resend when RESEND_API_KEY is configured.
 */
export async function sendNoOopsEmail(
  env: Pick<Env, "RESEND_API_KEY">,
  payload: EmailPayload,
): Promise<{ sent: boolean; id?: string; error?: string }> {
  if (!env.RESEND_API_KEY) {
    return { sent: false, error: "RESEND_API_KEY is not configured" };
  }
  // A slow email service must not hold up the page: people may be waiting for codes that are shown only once.
  const res = await fetch("https://api.resend.com/emails", {
    signal: AbortSignal.timeout(8000),
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: "NoOops <alerts@nooops.dev>",
      ...(payload.replyTo ? { reply_to: payload.replyTo } : {}),
      to: [payload.to],
      subject: payload.subject,
      html: payload.html,
      text: payload.text,
    }),
  }).catch(() => null);
  if (!res) return { sent: false, error: "the email service did not answer" };
  if (!res.ok) {
    const errText = await res.text().catch(() => "Resend error");
    return { sent: false, error: errText };
  }
  const data = (await res.json().catch(() => ({}))) as { id?: string };
  return { sent: true, id: data.id };
}
