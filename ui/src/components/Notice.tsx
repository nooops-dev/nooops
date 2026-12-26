// A short message on a page. An icon and no box, so it never looks like a field to type in.
import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2 } from "./icons.js";

const TONES = { warn: "text-[#FFB95F]", error: "text-[#FFB4AB]", ok: "text-[#4BE277]" };

export function Notice({ tone = "warn", role, className = "", children }: { tone?: keyof typeof TONES; role?: "alert" | "status"; className?: string; children: ReactNode }) {
  const Icon = tone === "ok" ? CheckCircle2 : AlertTriangle;
  return (
    <div role={role} className={`flex items-start gap-2 text-sm ${TONES[tone]} ${className}`}>
      <Icon aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
      <p className="min-w-0">{children}</p>
    </div>
  );
}
