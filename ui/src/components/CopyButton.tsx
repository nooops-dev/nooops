import { useEffect, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, Check, Copy } from "./icons.js";

const DEFAULT_SENSITIVE_CLEAR_MS = 30_000;
let lastCopiedByApp: string | null = null;
let activeClearTimer: number | null = null;

export async function clearCopiedClipboard(): Promise<void> {
  if (activeClearTimer !== null) {
    window.clearTimeout(activeClearTimer);
    activeClearTimer = null;
  }
  if (lastCopiedByApp === null) return;
  lastCopiedByApp = null;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText("");
    } else {
      fallbackCopyText("");
    }
  } catch {
    // Clipboard write may fail if window lost focus.
  }
}

function scheduleSensitiveClipboardClear(expectedText: string, delayMs: number) {
  if (activeClearTimer !== null) {
    window.clearTimeout(activeClearTimer);
    activeClearTimer = null;
  }
  if (!expectedText || delayMs <= 0) return;
  activeClearTimer = window.setTimeout(async () => {
    activeClearTimer = null;
    if (lastCopiedByApp !== expectedText) return;
    try {
      const perm = await navigator.permissions?.query?.({ name: "clipboard-read" as PermissionName });
      if (perm?.state === "granted" && navigator.clipboard?.readText) {
        const current = await navigator.clipboard.readText();
        if (current !== expectedText) return;
      }
    } catch {
      // Permissions API or clipboard-read not supported; proceed only when lastCopiedByApp still matches.
    }
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText("");
      } else {
        fallbackCopyText("");
      }
    } catch {
      // Clipboard write may fail if window lost focus.
    }
    if (lastCopiedByApp === expectedText) {
      lastCopiedByApp = null;
    }
  }, delayMs);
}

function fallbackCopyText(text: string): boolean {
  try {
    const el = document.createElement("textarea");
    el.value = text;
    el.setAttribute("readonly", "");
    el.style.position = "fixed";
    el.style.left = "-9999px";
    el.style.opacity = "0";
    document.body.appendChild(el);
    el.focus();
    el.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

export function CopyButton({
  text,
  label = "Copy",
  copiedLabel = "Copied",
  failedLabel = "Copy failed",
  icon,
  ariaLabel,
  className = "",
  sensitive = false,
  clearAfterMs,
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  failedLabel?: string;
  icon?: ReactNode;
  ariaLabel?: string;
  className?: string;
  sensitive?: boolean;
  clearAfterMs?: number;
}) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  function flash(next: "copied" | "failed") {
    setStatus(next);
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setStatus("idle");
      timerRef.current = null;
    }, 1800);
  }

  return (
    <button
      type="button"
      aria-label={ariaLabel}
      onClick={async () => {
        const clearMs = clearAfterMs ?? (sensitive ? DEFAULT_SENSITIVE_CLEAR_MS : 0);
        if (navigator.clipboard?.writeText) {
          try {
            await navigator.clipboard.writeText(text);
            lastCopiedByApp = text;
            if (clearMs > 0) scheduleSensitiveClipboardClear(text, clearMs);
            flash("copied");
            return;
          } catch {
            // Fall through to execCommand fallback on insecure origins / denied permissions.
          }
        }
        const ok = fallbackCopyText(text);
        if (ok) {
          lastCopiedByApp = text;
          if (clearMs > 0) scheduleSensitiveClipboardClear(text, clearMs);
        }
        flash(ok ? "copied" : "failed");
      }}
      className={className}
    >
      {status === "copied" ? (
        <Check className="w-3.5 h-3.5 text-[#4BE277]" />
      ) : status === "failed" ? (
        <AlertTriangle className="w-3.5 h-3.5 text-[#FFB4AB]" />
      ) : (
        icon ?? <Copy className="w-3.5 h-3.5" />
      )}
      {status === "copied" ? copiedLabel : status === "failed" ? failedLabel : label}
    </button>
  );
}
