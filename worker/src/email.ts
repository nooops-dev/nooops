import type { Env } from "./env.js";

export interface EmailPayload {
  to: string;
  subject: string;
  html: string;
  text: string;
  from?: string;
  headers?: Record<string, string>;
}

export interface BrandedEmailOptions {
  eyebrow: string;
  title: string;
  bodyHtml: string;
  code?: string;
  ctaLabel?: string;
  ctaUrl?: string;
  footerNote?: string;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeCtaUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Renders a dark-themed HTML email branded for nooops.dev.
 */
export function renderNoOopsEmailHtml(opts: BrandedEmailOptions): string {
  const safeEyebrow = escapeHtml(opts.eyebrow);
  const safeTitle = escapeHtml(opts.title);
  const safeCode = opts.code ? escapeHtml(opts.code) : "";
  const safeCtaLabel = opts.ctaLabel ? escapeHtml(opts.ctaLabel) : "";
  const sanitizedCta = opts.ctaUrl ? sanitizeCtaUrl(opts.ctaUrl) : null;
  const safeCtaUrl = sanitizedCta ? escapeHtml(sanitizedCta) : "";
  const safeFooterNote = opts.footerNote ? escapeHtml(opts.footerNote) : "";

  const codeBlock = safeCode
    ? `<div style="margin:20px 0;padding:16px 20px;background-color:#060F16;border:1px solid #29313A;border-radius:10px;text-align:center;">
         <span style="font-family:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;font-size:28px;font-weight:700;letter-spacing:6px;color:#4BE277;">${safeCode}</span>
       </div>`
    : "";

  const ctaBlock =
    safeCtaLabel && safeCtaUrl
      ? `<div style="margin:24px 0 16px;">
           <a href="${safeCtaUrl}" style="display:inline-block;padding:12px 22px;background-color:#4BE277;color:#051209;font-weight:700;font-size:14px;text-decoration:none;border-radius:8px;">${safeCtaLabel}</a>
         </div>
         <p style="margin:0 0 12px;font-size:12px;color:#A3ACB6;word-break:break-all;">Or open this link: <a href="${safeCtaUrl}" style="color:#4BE277;">${safeCtaUrl}</a></p>`
      : "";

  const footerNote = safeFooterNote
    ? `<p style="margin:16px 0 0;font-size:12px;line-height:1.5;color:#A3ACB6;">${safeFooterNote}</p>`
    : "";

  return `<!doctype html>
<html lang="en">
  <body style="margin:0;padding:28px 16px;background-color:#0B141C;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#DAE3EE;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;">
      <tr>
        <td style="padding-bottom:16px;">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
            <tr>
              <td style="font-size:18px;font-weight:700;letter-spacing:-0.02em;color:#DAE3EE;">
                <span style="color:#4BE277;">∞</span> NoOops
              </td>
              <td align="right" style="font-family:'SFMono-Regular',Consolas,monospace;font-size:12px;color:#A3ACB6;">
                nooops.dev
              </td>
            </tr>
          </table>
        </td>
      </tr>
      <tr>
        <td style="background-color:#141C24;border:1px solid #29313A;border-radius:14px;padding:28px 24px;">
          <div style="display:inline-block;margin-bottom:12px;padding:3px 9px;border-radius:999px;background-color:#003919;border:1px solid #22C55E;font-family:'SFMono-Regular',Consolas,monospace;font-size:11px;font-weight:600;color:#4BE277;text-transform:uppercase;letter-spacing:0.06em;">
            ${safeEyebrow}
          </div>
          <h1 style="margin:0 0 12px;font-size:20px;font-weight:600;line-height:1.3;color:#DAE3EE;">
            ${safeTitle}
          </h1>
          <div style="font-size:14px;line-height:1.6;color:#C4CDD7;">
            ${opts.bodyHtml}
          </div>
          ${codeBlock}
          ${ctaBlock}
          ${footerNote}
        </td>
      </tr>
      <tr>
        <td style="padding-top:16px;font-size:11px;color:#7D8894;text-align:center;">
          nooops.dev · Encrypted Credential Vault &amp; Broker · AES-256-GCM + AAD
        </td>
      </tr>
    </table>
  </body>
</html>`;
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
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: payload.from ?? "NoOops <alerts@nooops.dev>",
      to: [payload.to],
      subject: payload.subject,
      html: payload.html,
      text: payload.text,
      ...(payload.headers && Object.keys(payload.headers).length > 0 ? { headers: payload.headers } : {}),
    }),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "Resend error");
    return { sent: false, error: errText };
  }
  const data = (await res.json().catch(() => ({}))) as { id?: string };
  return { sent: true, id: data.id };
}
