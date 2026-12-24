import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { sanitizeDisplayText, sanitizeSingleLineText } from "@nooops/shared";
import { api, ApiError } from "../api.js";
import { PhoneSetup } from "./PhoneSetup.js";
import { AlertTriangle, ChevronDown, Laptop, Shield } from "./icons.js";

type Severity = "low" | "medium" | "high" | "critical";
type ApprovalState = "pending" | "approved" | "denied" | "expired" | "consumed";

export interface Approval {
  id: string;
  device_id?: string;
  device_name: string;
  agent_label: string;
  request_hash?: string;
  scope: string;
  service: string;
  method: string;
  host: string;
  path: string;
  derived_path_prefix?: string;
  query_summary: string;
  body_summary: string;
  summary: string;
  severity: Severity;
  state: ApprovalState;
  deny_reason: string | null;
  created_at: number;
  expires_at: number;
  consumed_status: number | null;
}

export function deriveApprovalPatternPrefix(item: Pick<Approval, "path" | "derived_path_prefix">): string {
  if (typeof item.derived_path_prefix === "string" && item.derived_path_prefix.trim()) {
    return sanitizeSingleLineText(item.derived_path_prefix.trim());
  }
  const raw = ((item.path ?? "/").split("?")[0] ?? "").split("#")[0] || "/";
  const withSlash = raw.startsWith("/") ? raw : `/${raw}`;
  const normalized = withSlash.replace(/\/{2,}/g, "/");
  if (normalized === "/") return "/";
  const hasTrailingSlash = normalized.endsWith("/");
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length === 0) return "/";
  if (parts.length === 3 && parts[0] === "repos") {
    return sanitizeSingleLineText(hasTrailingSlash ? `/${parts.join("/")}/` : `/${parts.join("/")}`);
  }
  const last = parts[parts.length - 1]!;
  const looksLikeId =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(last) ||
    /^\d{4,}$/.test(last) ||
    /^[0-9a-f]{16,}$/i.test(last) ||
    /^(ch|pi|re|sub|cus|in|tr|po|pm|seti|tok|acct|src|card|ba|evt|cs|si|ii|price|prod)_[A-Za-z0-9]{8,}$/.test(last);
  if (looksLikeId && parts.length > 1) {
    return sanitizeSingleLineText(`/${parts.slice(0, -1).join("/")}/`);
  }
  return sanitizeSingleLineText(hasTrailingSlash ? `/${parts.join("/")}/` : `/${parts.join("/")}`);
}

interface Rule {
  id: string;
  provider: string;
  summary: string;
  severity: Severity;
  enabled: boolean;
}

interface ApprovalGrant {
  id: string;
  device_id: string;
  device_name?: string | null;
  service: string;
  method: string;
  host: string;
  path_prefix: string;
  created_at: number;
  expires_at: number;
}

interface CustomRule {
  id: string;
  service: string;
  method: string;
  path_prefix: string;
  summary: string;
  severity: "high" | "critical" | "medium";
  enabled: number | boolean;
  created_at: number;
  updated_at: number;
}

const APPROVE_DELAY_MS = 1500;
const REFRESH_MS = 3000;

const STATE_LABEL: Record<ApprovalState, string> = {
  pending: "Waiting",
  approved: "Approved, not used yet",
  denied: "Denied",
  expired: "Expired",
  consumed: "Approved and sent",
};

export function clock(sec: number): string {
  const d = new Date(sec * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function countdown(sec: number): string {
  const s = Math.max(0, sec);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

function severityColor(severity: Severity): string {
  return severity === "critical" ? "text-[#FFB4AB]" : "text-[#FFB95F]";
}

function severityLabel(severity: Severity): string {
  return severity === "critical" ? "Critical" : severity === "high" ? "High risk" : severity === "medium" ? "Medium risk" : "Low risk";
}

function SeverityChip({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-md bg-[#222B33] px-2 py-0.5 text-xs font-medium ${severityColor(severity)}`}>
      <AlertTriangle className="h-3.5 w-3.5" />
      {severityLabel(severity)}
    </span>
  );
}

/** Lets a long address wrap after a slash instead of in the middle of a word. */
function breakAtSlashes(address: string) {
  return address.split(/(?<=\/)/).map((part, i) => <Fragment key={i}>{part}<wbr /></Fragment>);
}

function CodeInput({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <input
      aria-label={label}
      autoComplete="one-time-code"
      autoFocus
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))}
      inputMode="numeric"
      placeholder="000 000"
      className="ui-code-input w-32 py-1.5 text-xs focus:border-[#FFB95F]"
      required
    />
  );
}

/** How a card decides. Without it, the dashboard flow is used (approve with a 6-digit code). */
export interface PhoneDecider {
  preparePattern?: (id: string, enabled: boolean) => void;
  approve: (id: string, options?: { allow_pattern_minutes?: 15 }) => Promise<void>;
  deny: (id: string) => Promise<void>;
  pauseDevice: (id: string) => Promise<void>;
  revokeDevice: (id: string) => Promise<void>;
}

export interface PausedDevice {
  id: string;
  name: string;
  quiet_deny_until: number;
}

export function PendingCard({ item, now, onDone, phone }: { item: Approval; now: number; onDone: () => void; phone?: PhoneDecider }) {
  const [open, setOpen] = useState(false);
  const [approving, setApproving] = useState(false);
  const [allowPattern, setAllowPattern] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [armed, setArmed] = useState(false);
  const [stopOpen, setStopOpen] = useState(false);
  const [confirmStop, setConfirmStop] = useState<"pause" | "revoke" | null>(null);

  async function stopDevice(kind: "pause" | "revoke") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      if (phone) {
        await (kind === "pause" ? phone.pauseDevice(item.id) : phone.revokeDevice(item.id));
      } else {
        const device = encodeURIComponent(item.device_id ?? "");
        await (kind === "pause"
          ? api(`/api/devices/${device}/quiet-deny`, { method: "POST", body: JSON.stringify({ minutes: 60 }) })
          : api(`/api/devices/${device}`, { method: "DELETE" }));
      }
      onDone();
    } catch (err) {
      setError(err instanceof ApiError || phone ? (err as Error).message : "Something went wrong. Nothing changed.");
    } finally {
      setBusy(false);
      setConfirmStop(null);
      setStopOpen(false);
    }
  }
  const safeSummary = sanitizeSingleLineText(item.summary);
  const safeDeviceName = sanitizeSingleLineText(item.device_name);
  const deviceName = safeDeviceName || "this device";
  const safeScope = sanitizeSingleLineText(item.scope);
  const safeMethod = sanitizeSingleLineText(item.method);
  const safeHost = sanitizeSingleLineText(item.host);
  const safePath = sanitizeSingleLineText(item.path);
  const safeQuerySummary = sanitizeDisplayText(item.query_summary);
  const safeBodySummary = sanitizeDisplayText(item.body_summary);
  const safeAgentLabel = sanitizeSingleLineText(item.agent_label);
  const patternPrefix = deriveApprovalPatternPrefix(item);

  // Short pause before Approve becomes active, so a reflex tap cannot approve.
  const [armLeft, setArmLeft] = useState(Math.ceil(APPROVE_DELAY_MS / 1000));
  useEffect(() => {
    const started = Date.now();
    const tick = window.setInterval(() => {
      const rem = APPROVE_DELAY_MS - (Date.now() - started);
      if (rem <= 0) {
        setArmed(true);
        setArmLeft(0);
        window.clearInterval(tick);
      } else {
        setArmLeft(Math.ceil(rem / 1000));
      }
    }, 250);
    return () => window.clearInterval(tick);
  }, []);

  async function decide(action: "approve" | "deny") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const canAllowPattern = allowPattern && item.severity !== "critical";
      if (phone) {
        await (action === "approve"
          ? phone.approve(item.id, canAllowPattern ? { allow_pattern_minutes: 15 } : undefined)
          : phone.deny(item.id));
      } else {
        await api(`/api/approvals/${encodeURIComponent(item.id)}/${action}`, {
          method: "POST",
          body: action === "approve"
            ? JSON.stringify({
                totp_code: code,
                request_hash: item.request_hash,
                ...(canAllowPattern ? { allow_pattern_minutes: 15 } : {}),
              })
            : undefined,
        });
      }
      setAllowPattern(false);
      onDone();
    } catch (err) {
      setError(err instanceof ApiError || phone ? (err as Error).message : "Something went wrong. Nothing was sent.");
      setCode("");
      if (err instanceof ApiError && err.status === 409) onDone();
    } finally {
      setBusy(false);
    }
  }

  const allowSimilar = (onSwitch?: (next: boolean) => void) => (
    <label className={`flex w-full cursor-pointer gap-2.5 text-xs text-[#DAE3EE] ${allowPattern ? "items-start" : "items-center"}`}>
      <input
        type="checkbox"
        checked={allowPattern}
        onChange={(e) => {
          setAllowPattern(e.target.checked);
          onSwitch?.(e.target.checked);
        }}
        className="shrink-0"
      />
      <span className="min-w-0 space-y-0.5">
        <span className="block">Also allow similar requests for 15 minutes</span>
        {allowPattern && (
          <span className="block font-mono text-[11px] text-[#A3ACB6] [overflow-wrap:anywhere]">
            Only {deviceName}, in {safeScope}: <span className="text-[#FFB95F]">{safeMethod}</span> {safeHost}, prefix <span className="text-[#DAE3EE]">{breakAtSlashes(patternPrefix)}</span>
          </span>
        )}
      </span>
    </label>
  );
  const sends = [safeQuerySummary && `Query: ${safeQuerySummary}`, safeBodySummary].filter(Boolean).join("\n\n");
  const left = item.expires_at - now;
  const deciding = !approving && !stopOpen;
  const action = `inline-flex items-center justify-center whitespace-nowrap text-center disabled:opacity-50 ${phone ? "min-h-[44px] px-1 text-xs min-[360px]:text-sm sm:px-4" : "min-h-8 px-1.5 text-xs sm:px-3"}`;
  const title = (
    <>
      <span className="sr-only">{severityLabel(item.severity)}: </span>
      {safeSummary}
    </>
  );
  return (
    <li className={`${phone ? "glass-panel" : "glass-well"} overflow-hidden rounded-xl`}>
      <div className="grid sm:grid-cols-[minmax(0,1fr)_auto]">
        <div className="min-w-0 space-y-3 p-4">
          <div className="flex items-start gap-3">
            <AlertTriangle aria-hidden="true" className={`h-6 w-6 shrink-0 ${severityColor(item.severity)}`} />
            <div className="min-w-0 flex-1">
              <div className="flex items-start justify-between gap-3 sm:justify-start">
                {phone
                  ? <h2 className="min-w-0 text-lg leading-6 text-[#DAE3EE] [overflow-wrap:anywhere]">{title}</h2>
                  : <h3 className="min-w-0 text-sm font-semibold leading-6 text-[#DAE3EE] [overflow-wrap:anywhere]">{title}</h3>}
                <span className={`mt-0.5 shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 font-mono tabular-nums text-xs ${left <= 60 ? "text-[#FFB4AB]" : "text-[#B5C1CF]"}`}>
                  <span className="sr-only">Time left to decide: </span>
                  {countdown(left)}
                </span>
              </div>
              {/* Always visible and never cut short: headings are general, so this line says what is really touched. */}
              <p className="mt-1 font-mono text-xs leading-5 text-[#B5C1CF] [overflow-wrap:anywhere]">
                {safeMethod} {breakAtSlashes(`${safeHost}${safePath}`)}
              </p>
              <p className="mt-1 flex flex-wrap items-center gap-x-1.5 text-xs text-[#A3ACB6]">
                <span className="[overflow-wrap:anywhere]">{safeDeviceName || "Unnamed device"}</span>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => setOpen((v) => !v)}
                  className={`inline-flex items-center gap-1 text-[#DAE3EE] hover:underline ${phone ? "-my-1.5 min-h-[36px]" : "min-h-6"}`}
                >
                  {open ? "View less" : "View more"}
                  <ChevronDown aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 ${open ? "rotate-180" : ""}`} />
                </button>
              </p>
            </div>
          </div>
          {deciding && phone && item.severity !== "critical" && allowSimilar((next) => phone.preparePattern?.(item.id, next))}
          {error && <p role="alert" className="text-xs text-[#FFB4AB]">{error}</p>}
        </div>

        {deciding && (
          // Same pair as device pairing: green Approve, grey Deny. Stop opens its own confirm step.
          <div className="order-last mx-4 grid grid-cols-[1.4fr_1fr_1fr] gap-2 border-t border-[#29313A] pb-4 pt-3 sm:order-none sm:ml-0 sm:flex sm:items-center sm:border-t-0 sm:py-4">
            <button type="button" disabled={busy} onClick={() => setStopOpen(true)} className={`ui-btn-secondary ${action}`}>
              <span>Stop <span className="max-[359px]:hidden">this </span>device</span>
            </button>
            <button type="button" disabled={busy} onClick={() => void decide("deny")} className={`ui-btn-secondary sm:min-w-20 ${action}`}>
              {busy ? "Working…" : "Deny"}
            </button>
            <button type="button" disabled={busy || !armed} onClick={() => (phone ? void decide("approve") : setApproving(true))} className={`ui-btn-primary sm:min-w-28 ${action}`}>
              {busy ? "Working…" : !armed ? `Approve (${armLeft}s)` : "Approve"}
            </button>
          </div>
        )}

        {open && (
          <div className="mx-4 space-y-3 border-t border-[#29313A] pb-4 pt-3 sm:col-span-2">
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs text-[#DAE3EE] [overflow-wrap:anywhere]">
              <dt className="text-[#A3ACB6]">Risk</dt><dd className={severityColor(item.severity)}>{severityLabel(item.severity)}</dd>
              <dt className="text-[#A3ACB6]">Scope</dt><dd>{safeScope}</dd>
              <dt className="text-[#A3ACB6]">Sent by</dt><dd>{safeAgentLabel || "Unknown"}</dd>
              <dt className="text-[#A3ACB6]">Asked at</dt><dd className="font-mono tabular-nums">{clock(item.created_at)}</dd>
              <dt className="text-[#A3ACB6]">Contents</dt><dd>{sends ? "Values that look like keys or passwords are hidden." : "None"}</dd>
            </dl>
            {sends && (
              <pre className="ui-scroll max-h-56 overflow-auto rounded-lg bg-[#060F16] p-3 font-mono text-xs text-[#B5C1CF] whitespace-pre-wrap [overflow-wrap:anywhere]">{sends}</pre>
            )}
          </div>
        )}
      </div>

      {approving ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void decide("approve");
          }}
          className="grid grid-cols-2 items-center gap-2 sm:flex sm:flex-wrap sm:justify-end mx-4 border-t border-[#29313A] pb-4 pt-3"
        >
          {item.severity !== "critical" && <div className="col-span-2 w-full">{allowSimilar()}</div>}
          <span className="col-span-2 sm:mr-auto text-xs text-[#A3ACB6]">Enter your 6-digit code to approve.</span>
          <div className="col-span-2 max-sm:[&_input]:w-full"><CodeInput value={code} onChange={setCode} label="6-digit authenticator code" /></div>
          <button type="button" onClick={() => { setApproving(false); setCode(""); setAllowPattern(false); setError(""); }} className={`ui-btn-secondary ${action}`}>
            Back
          </button>
          <button disabled={busy || code.length !== 6} className={`ui-btn-primary disabled:opacity-50 ${action}`}>
            {busy ? "Working…" : "Confirm approve"}
          </button>
        </form>
      ) : stopOpen ? (
        <div className={`grid ${confirmStop ? "grid-cols-2" : "grid-cols-[1fr_1.5fr_1fr]"} items-center gap-2 mx-4 border-t border-[#29313A] pb-4 pt-3 sm:flex sm:flex-wrap sm:justify-end`}>
          <span className="col-span-full w-full text-xs text-[#A3ACB6]">
            {confirmStop === "pause"
              ? `Pause ${deviceName} for one hour? Its risky requests are blocked without asking you, and anything waiting is denied.`
              : confirmStop === "revoke"
                ? `Revoke ${deviceName}? It loses all access until you connect it again.`
                : `Pause blocks risky requests from ${deviceName} for one hour. Revoke removes its access.`}
          </span>
          <button type="button" disabled={busy} onClick={() => (confirmStop ? setConfirmStop(null) : setStopOpen(false))} className={`ui-btn-secondary disabled:opacity-50 ${action}`}>
            Back
          </button>
          {confirmStop === null ? (
            <>
              <button type="button" onClick={() => setConfirmStop("pause")} className={`ui-btn-secondary ${action}`}>
                Pause 1 hour
              </button>
              <button type="button" onClick={() => setConfirmStop("revoke")} className={`ui-btn-secondary ${action}`}>
                <span>Revoke<span className="max-sm:hidden"> device</span></span>
              </button>
            </>
          ) : (
            <button type="button" disabled={busy} onClick={() => void stopDevice(confirmStop)} className={`ui-btn-danger disabled:opacity-50 ${action}`}>
              {busy ? "Working…" : confirmStop === "pause" ? "Confirm pause" : "Confirm revoke"}
            </button>
          )}
        </div>
      ) : null}
    </li>
  );
}

function PausedRow({ device, onDone }: { device: PausedDevice; onDone: () => void }) {
  const [resuming, setResuming] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function resume(e: React.FormEvent) {
    e.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setError("");
    try {
      await api(`/api/devices/${encodeURIComponent(device.id)}/quiet-deny`, {
        method: "POST",
        body: JSON.stringify({ minutes: 0, totp_code: code }),
      });
      setResuming(false);
      setCode("");
      onDone();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong. Nothing changed.");
      setCode("");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="glass-well rounded-xl p-4 space-y-3">
      <div className="space-y-1">
        <p className="flex flex-wrap items-center gap-x-1.5 text-sm text-[#DAE3EE]">
          <Laptop className="h-4 w-4 shrink-0 text-[#A3ACB6]" />
          <span className="font-semibold">{sanitizeSingleLineText(device.name) || "Unnamed device"}</span>
          <span className="rounded-md bg-[#222B33] px-2 py-0.5 text-xs text-[#FFB95F]">Paused until {clock(device.quiet_deny_until).slice(0, 5)}</span>
        </p>
        <p className="text-xs text-[#A3ACB6]">Risky requests from this device are blocked without asking you. Ordinary requests keep working.</p>
      </div>
      {error && <p role="alert" className="text-xs text-[#FFB4AB]">{error}</p>}
      {resuming ? (
        <form onSubmit={(e) => void resume(e)} className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3">
          <span className="w-full sm:w-auto sm:mr-auto text-xs text-[#A3ACB6]">Enter your 6-digit code to resume this device.</span>
          <CodeInput value={code} onChange={setCode} label="6-digit authenticator code to resume device" />
          <button
            type="button"
            disabled={busy}
            onClick={() => { setResuming(false); setCode(""); setError(""); }}
            className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50"
          >
            Cancel
          </button>
          <button type="submit" disabled={busy || code.length !== 6} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
            {busy ? "Resuming…" : "Confirm resume"}
          </button>
        </form>
      ) : (
        <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
          <button type="button" disabled={busy} onClick={() => { setResuming(true); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50">
            Resume now
          </button>
        </div>
      )}
    </div>
  );
}

function RuleRow({ rule, disabledAll, onChanged }: { rule: { id: string; label: string; hint: string; enabled: boolean }; disabledAll?: boolean; onChanged: () => void }) {
  const [asking, setAsking] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function save(enabled: boolean, totp?: string) {
    setBusy(true);
    setError("");
    try {
      await api(`/api/approval-rules/${encodeURIComponent(rule.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled, ...(totp ? { totp_code: totp } : {}) }),
      });
      setAsking(false);
      setCode("");
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not save. Nothing changed.");
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const inputId = `approval-rule-${rule.id}`;
  return (
    <li className="py-2.5">
      <div className="flex items-start gap-3">
        <input
          id={inputId}
          type="checkbox"
          checked={rule.enabled}
          disabled={busy || disabledAll}
          onChange={(e) => (e.target.checked ? void save(true) : setAsking(true))}
          className="mt-0.5 shrink-0"
        />
        <label htmlFor={inputId} className={`min-w-0 text-sm ${disabledAll ? "opacity-50" : ""}`}>
          <span className="text-[#DAE3EE]">{rule.label}</span>
          <span className="block text-xs text-[#A3ACB6]">{rule.hint}</span>
        </label>
      </div>
      {asking && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save(false, code);
          }}
          className="mt-2 flex flex-wrap items-center gap-2 sm:pl-9"
        >
          <span className="text-xs text-[#FFB95F]">Turning this off lets agents do it without asking. Enter your code to confirm.</span>
          <CodeInput value={code} onChange={setCode} label="6-digit authenticator code" />
          <button type="button" onClick={() => { setAsking(false); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
          <button disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50">{busy ? "Working…" : "Turn off"}</button>
        </form>
      )}
      {error && <p role="alert" className="mt-1 sm:pl-9 text-xs text-[#FFB4AB]">{error}</p>}
    </li>
  );
}

function CustomRuleRow({ rule, disabledAll, onChanged }: { rule: CustomRule; disabledAll?: boolean; onChanged: () => void }) {
  const isEnabled = Boolean(rule.enabled);
  const [action, setAction] = useState<"disable" | "delete" | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function toggleEnable() {
    setBusy(true);
    setError("");
    try {
      await api(`/api/approval-rules/custom/${encodeURIComponent(rule.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: true }),
      });
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update rule.");
    } finally {
      setBusy(false);
    }
  }

  async function confirmAction(e: React.FormEvent) {
    e.preventDefault();
    if (!action) return;
    setBusy(true);
    setError("");
    try {
      if (action === "disable") {
        await api(`/api/approval-rules/custom/${encodeURIComponent(rule.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: false, totp_code: code }),
        });
      } else {
        await api(`/api/approval-rules/custom/${encodeURIComponent(rule.id)}`, {
          method: "DELETE",
          body: JSON.stringify({ totp_code: code }),
        });
      }
      setAction(null);
      setCode("");
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update rule.");
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const inputId = `custom-approval-rule-${rule.id}`;
  return (
    <li className="py-2.5 space-y-2">
      <div className="flex flex-wrap items-start gap-3">
        <input
          id={inputId}
          type="checkbox"
          checked={isEnabled}
          disabled={busy || disabledAll}
          onChange={(e) => {
            setError("");
            if (e.target.checked) void toggleEnable();
            else { setAction("disable"); setCode(""); }
          }}
          className="mt-0.5 shrink-0"
        />
        <label htmlFor={inputId} className={`min-w-0 flex-1 text-sm ${disabledAll ? "opacity-50" : ""}`}>
          <span className="flex flex-wrap items-center gap-2">
            <span className="text-[#DAE3EE]">{sanitizeSingleLineText(rule.summary)}</span>
            <SeverityChip severity={rule.severity} />
          </span>
          <span className="mt-0.5 block font-mono text-xs text-[#A3ACB6] [overflow-wrap:anywhere]">
            {sanitizeSingleLineText(rule.service)} · {sanitizeSingleLineText(rule.method)} {sanitizeSingleLineText(rule.path_prefix)}
          </span>
        </label>
        <button
          type="button"
          disabled={busy}
          onClick={() => { setError(""); setAction("delete"); setCode(""); }}
          className="ui-btn-secondary px-2.5 py-1 text-xs disabled:opacity-50"
        >
          Delete
        </button>
      </div>
      {action && (
        <form onSubmit={(e) => void confirmAction(e)} className="flex flex-wrap items-center gap-2 sm:pl-9">
          <span className="text-xs text-[#FFB95F]">
            {action === "delete"
              ? "Delete this custom rule? Enter your 6-digit code to confirm."
              : "Turning this off lets agents do it without asking. Enter your code to confirm."}
          </span>
          <CodeInput value={code} onChange={setCode} label="6-digit authenticator code" />
          <button type="button" onClick={() => { setAction(null); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
          <button disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50">
            {busy ? "Working…" : action === "delete" ? "Confirm delete" : "Turn off"}
          </button>
        </form>
      )}
      {error && <p role="alert" className="sm:pl-9 text-xs text-[#FFB4AB]">{error}</p>}
    </li>
  );
}

/** One data source, two pages: "approvals" is what to decide now, "rules" is when to ask. */
export function ApprovalsPanel({ view, onPendingCount, onOpenHistory, onOpenRules }: { view: "approvals" | "rules"; onPendingCount?: (n: number) => void; onOpenHistory?: () => void; onOpenRules?: () => void }) {
  const [items, setItems] = useState<Approval[] | null>(null);
  const [paused, setPaused] = useState<PausedDevice[]>([]);
  const [grants, setGrants] = useState<ApprovalGrant[] | null>(null);
  const [revokingGrantId, setRevokingGrantId] = useState<string | null>(null);
  const [grantError, setGrantError] = useState("");
  const [rules, setRules] = useState<{ enabled: boolean; rules: Rule[] } | null>(null);
  const [rulesErr, setRulesErr] = useState("");
  const [customRules, setCustomRules] = useState<CustomRule[] | null>(null);
  const [customRulesErr, setCustomRulesErr] = useState("");
  const [ruleService, setRuleService] = useState("");
  const [ruleMethod, setRuleMethod] = useState("POST");
  const [rulePathPrefix, setRulePathPrefix] = useState("/");
  const [ruleSummary, setRuleSummary] = useState("");
  const [ruleSeverity, setRuleSeverity] = useState<"high" | "critical" | "medium">("high");
  const [ruleBusy, setRuleBusy] = useState(false);
  const [ruleError, setRuleError] = useState("");
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  const [loadError, setLoadError] = useState("");
  const skew = useRef(0);
  const countCb = useRef(onPendingCount);
  countCb.current = onPendingCount;

  const loadGrants = useCallback(async () => {
    try {
      const res = await api<{ grants: ApprovalGrant[] }>("/api/approval-grants");
      setGrants(res.grants ?? []);
      setGrantError("");
    } catch {
      /* keep existing state on transient errors */
    }
  }, []);

  const loadCustomRules = useCallback(async () => {
    try {
      const res = await api<{ rules: CustomRule[] }>("/api/approval-rules/custom");
      setCustomRules(res.rules ?? []);
      setCustomRulesErr("");
    } catch (err) {
      setCustomRulesErr(err instanceof ApiError ? err.message : "Could not load custom approval rules.");
    }
  }, []);

  const load = useCallback(async () => {
    try {
      const res = await api<{ now: number; approvals: Approval[]; paused_devices?: PausedDevice[] }>("/api/approvals?include_hash=1");
      skew.current = res.now - Math.floor(Date.now() / 1000);
      setItems(res.approvals);
      setPaused(res.paused_devices ?? []);
      setLoadError("");
      countCb.current?.(res.approvals.filter((a) => a.state === "pending").length);
    } catch (err) {
      setLoadError(err instanceof ApiError ? err.message : "Could not load approvals.");
    }
  }, []);

  const loadRules = useCallback(async () => {
    try {
      setRules(await api<{ enabled: boolean; rules: Rule[] }>("/api/approval-rules"));
      setRulesErr("");
    } catch (err) {
      setRulesErr(err instanceof ApiError ? err.message : "Could not load approval rules.");
    }
  }, []);

  useEffect(() => {
    void load();
    void loadRules();
    void loadGrants();
    void loadCustomRules();
    const refresh = window.setInterval(() => {
      void load();
      void loadGrants();
    }, REFRESH_MS);
    const tick = window.setInterval(() => setNow(Math.floor(Date.now() / 1000) + skew.current), 1000);
    return () => {
      window.clearInterval(refresh);
      window.clearInterval(tick);
    };
  }, [load, loadRules, loadGrants, loadCustomRules]);

  async function revokeGrant(id: string) {
    setRevokingGrantId(id);
    setGrantError("");
    try {
      await api(`/api/approval-grants/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadGrants();
    } catch (err) {
      setGrantError(err instanceof ApiError ? err.message : "Could not revoke grant.");
    } finally {
      setRevokingGrantId(null);
    }
  }

  async function addCustomRule(e: React.FormEvent) {
    e.preventDefault();
    if (ruleBusy) return;
    setRuleBusy(true);
    setRuleError("");
    try {
      await api("/api/approval-rules/custom", {
        method: "POST",
        body: JSON.stringify({
          service: ruleService.trim().toLowerCase(),
          method: ruleMethod.trim().toUpperCase(),
          path_prefix: rulePathPrefix.trim() || "/",
          summary: ruleSummary.trim(),
          severity: ruleSeverity,
        }),
      });
      setRuleService("");
      setRuleMethod("POST");
      setRulePathPrefix("/");
      setRuleSummary("");
      setRuleSeverity("high");
      await loadCustomRules();
    } catch (err) {
      setRuleError(err instanceof ApiError ? err.message : "Could not add custom rule.");
    } finally {
      setRuleBusy(false);
    }
  }

  const pending = (items ?? []).filter((a) => a.state === "pending" && a.expires_at >= now);
  const past = (items ?? []).filter((a) => !pending.includes(a)).slice(0, 15);
  const activeGrants = (grants ?? []).filter((g) => g.expires_at > now);
  const rulesOff = rules ? (rules.enabled ? rules.rules.filter((r) => !r.enabled).length : rules.rules.length) : 0;

  return (
    <div className="space-y-6">
      {view === "approvals" && <>
      <section aria-labelledby="approvals-waiting" className="glass-panel rounded-xl p-4 sm:p-5 space-y-4">
        <div className="border-b border-[#29313A] pb-3">
          <h2 id="approvals-waiting" className="font-headline text-xl text-[#DAE3EE]">Waiting for you</h2>
          <p className="mt-1 text-xs text-[#A3ACB6]">
            Nothing is sent until you approve that exact request. If you do nothing, it stays blocked.
          </p>
        </div>
        {loadError && <p role="alert" className="text-sm text-[#FFB4AB]">{loadError}</p>}
        {rules && !rules.enabled && (
          <p className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
            Approvals are switched off. Risky requests go straight through.
          </p>
        )}
        {paused.filter((d) => d.quiet_deny_until > now).map((d) => (
          <PausedRow key={d.id} device={d} onDone={() => void load()} />
        ))}
        <div aria-live="polite">
          {items === null ? (
            <p className="text-sm text-[#A3ACB6]">Loading…</p>
          ) : pending.length === 0 ? (
            <div className="glass-well rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-3">
                <Shield aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
                <p className="text-sm font-semibold text-[#DAE3EE]">Nothing is waiting.</p>
              </div>
              <p className="text-xs text-[#A3ACB6]">This page checks for new requests every few seconds.</p>
            </div>
          ) : (
            <ul className="space-y-3">
              {pending.map((item) => (
                <PendingCard
                  key={item.id}
                  item={item}
                  now={now}
                  onDone={() => {
                    void load();
                    void loadGrants();
                  }}
                />
              ))}
            </ul>
          )}
        </div>
      </section>

      <section aria-labelledby="active-grants-heading" className="glass-panel rounded-xl p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#29313A] pb-3">
          <div>
            <h2 id="active-grants-heading" className="font-semibold flex items-center gap-2 text-[#DAE3EE]">
              Allowed for 15 minutes
              <span className="font-mono text-[11px] px-2 py-0.5 rounded-sm bg-[#182028] border border-[#29313A] text-[#B5C1CF] tabular-nums">
                {activeGrants.length}
              </span>
            </h2>
            <p className="mt-0.5 text-xs text-[#A3ACB6]">
              Similar requests from the same device go through without asking until the time is up.
            </p>
          </div>
        </div>
        {grantError && <p role="alert" className="text-xs text-[#FFB4AB]">{grantError}</p>}
        {grants === null ? (
          <p className="text-sm text-[#A3ACB6]">Loading…</p>
        ) : activeGrants.length === 0 ? (
          <p className="text-xs text-[#A3ACB6]">Nothing is allowed right now.</p>
        ) : (
          <ul className="divide-y divide-[#29313A]">
            {activeGrants.map((g) => (
              <li key={g.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-[#FFB95F]">{sanitizeSingleLineText(g.method)}</span>
                    <span className="font-semibold text-[#DAE3EE]">{sanitizeSingleLineText(g.service)}</span>
                    <span className="font-mono text-[#A3ACB6] [overflow-wrap:anywhere]">{sanitizeSingleLineText(g.host)}{sanitizeSingleLineText(g.path_prefix)}</span>
                  </div>
                  <p className="text-xs text-[#A3ACB6]">
                    Device <span className="font-mono text-[#DAE3EE]">{sanitizeSingleLineText(g.device_name || g.device_id)}</span> · Expires at{" "}
                    <span className="font-mono tabular-nums text-[#DAE3EE]">{clock(g.expires_at)}</span>
                  </p>
                </div>
                <button
                  type="button"
                  disabled={revokingGrantId === g.id}
                  onClick={() => void revokeGrant(g.id)}
                  className="ui-btn-danger px-2.5 py-1 text-xs disabled:opacity-50 shrink-0"
                >
                  {revokingGrantId === g.id ? "Revoking…" : "Revoke"}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <details className="group rounded-xl border border-[#29313A] glass-panel p-4 sm:p-5">
        <summary className="flex cursor-pointer list-none select-none items-center gap-3 group-open:border-b group-open:border-white/10 group-open:pb-3">
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-2 font-semibold">
              Past decisions
              <span className="font-mono text-[11px] px-2 py-0.5 rounded-sm bg-[#182028] border border-[#29313A] text-[#B5C1CF]">{past.length}</span>
            </span>
            <span className="mt-0.5 block text-xs text-[#A3ACB6]">Approved, denied and expired requests from the last 7 days.</span>
          </span>
          <ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform group-open:rotate-180" />
        </summary>
        <div className="mt-2">
          {past.length === 0 ? (
            <p className="pt-3 text-sm text-[#A3ACB6]">Nothing yet.</p>
          ) : (
            <ul className="divide-y divide-[#29313A]">
              {past.map((a) => (
                <li key={a.id} className="py-2.5 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm text-[#DAE3EE]">{sanitizeSingleLineText(a.summary)}</span>
                    <span
                      className={`rounded-md bg-[#222B33] px-2 py-0.5 text-xs ${
                        a.state === "consumed" || a.state === "approved" ? "text-[#4BE277]" : a.state === "denied" ? "text-[#FFB4AB]" : "text-[#B5C1CF]"
                      }`}
                    >
                      {a.deny_reason === "device_revoked" ? "Denied (device removed)" : a.deny_reason === "quiet_deny" ? "Denied (device paused)" : STATE_LABEL[a.state]}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-[#A3ACB6] [overflow-wrap:anywhere]">
                    {sanitizeSingleLineText(a.method)} {sanitizeSingleLineText(a.host)}
                    {sanitizeSingleLineText(a.path)}
                  </p>
                  <p className="text-xs text-[#A3ACB6]">
                    {sanitizeSingleLineText(a.device_name) || "Unnamed device"} · <span className="font-mono tabular-nums">{clock(a.created_at)}</span>
                  </p>
                </li>
              ))}
            </ul>
          )}
          {onOpenHistory && (
            <p className="pt-3 text-xs text-[#A3ACB6]">
              Older entries are in the{" "}
              <button type="button" onClick={onOpenHistory} className="underline text-[#4BE277]">Activity</button>.
            </p>
          )}
        </div>
      </details>

      {onOpenRules && (
        <p className="text-xs text-[#A3ACB6]">
          Want to be asked more or less often, or approve from your phone? Go to{" "}
          <button type="button" onClick={onOpenRules} className="underline text-[#4BE277]">Approval rules</button>.
        </p>
      )}
      </>}

      {view === "rules" && <>
      <PhoneSetup now={now} />

      <details open className="group rounded-xl border border-[#29313A] glass-panel p-4 sm:p-5">
        <summary className="flex cursor-pointer list-none select-none items-center gap-3 group-open:border-b group-open:border-white/10 group-open:pb-3">
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-2 font-semibold">
              What needs approval
              {rules && (
                <span className={`font-mono text-[11px] px-2 py-0.5 rounded-sm bg-[#182028] border border-[#29313A] ${rulesOff > 0 ? "text-[#FFB95F]" : "text-[#4BE277]"}`}>
                  {!rules.enabled ? "ALL OFF" : rulesOff > 0 ? `${rulesOff} OFF` : "ALL ON"}
                </span>
              )}
            </span>
            <span className="mt-0.5 block text-xs text-[#A3ACB6]">Choose which risky requests are held. Switching one off needs your 6-digit code.</span>
          </span>
          <ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform group-open:rotate-180" />
        </summary>
        <div className="mt-2">
          {rules === null ? (
            rulesErr ? (
              <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-[#FFB4AB]">
                <span>{rulesErr}</span>
                <button type="button" onClick={() => void loadRules()} className="ui-btn-secondary px-2.5 py-1 text-xs">Retry</button>
              </div>
            ) : (
              <p className="text-sm text-[#A3ACB6]">Loading…</p>
            )
          ) : (
            <ul className="divide-y divide-[#29313A]">
              <RuleRow
                rule={{ id: "all", label: "Ask me before risky requests", hint: "Master switch for everything below.", enabled: rules.enabled }}
                onChanged={() => void loadRules()}
              />
              {rules.rules.map((r) => (
                <RuleRow
                  key={r.id}
                  rule={{ id: r.id, label: r.summary, hint: `${r.provider} · ${r.severity === "critical" ? "critical" : r.severity === "high" ? "high risk" : `${r.severity} risk`}`, enabled: r.enabled }}
                  disabledAll={!rules.enabled}
                  onChanged={() => void loadRules()}
                />
              ))}
            </ul>
          )}
        </div>
      </details>

      <details className="group rounded-xl border border-[#29313A] glass-panel p-4 sm:p-5">
        <summary className="flex cursor-pointer list-none select-none items-center gap-3 group-open:border-b group-open:border-white/10 group-open:pb-3">
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-2 font-semibold">
              Your own rules
              <span className="font-mono text-[11px] px-2 py-0.5 rounded-sm bg-[#182028] border border-[#29313A] text-[#B5C1CF] tabular-nums">
                {customRules?.length ?? 0}
              </span>
            </span>
            <span className="mt-0.5 block text-xs text-[#A3ACB6]">
              Hold more requests for approval. Switching off or deleting a rule needs your 6-digit code.
            </span>
          </span>
          <ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform group-open:rotate-180" />
        </summary>
        <div className="mt-3 space-y-4">
          {customRules === null ? (
            customRulesErr ? (
              <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-[#FFB4AB]">
                <span>{customRulesErr}</span>
                <button type="button" onClick={() => void loadCustomRules()} className="ui-btn-secondary px-2.5 py-1 text-xs">Retry</button>
              </div>
            ) : (
              <p className="text-sm text-[#A3ACB6]">Loading…</p>
            )
          ) : customRules.length === 0 ? (
            <p className="text-xs text-[#A3ACB6]">No rules of your own yet.</p>
          ) : (
            <ul className="divide-y divide-[#29313A]">
              {customRules.map((r) => (
                <CustomRuleRow
                  key={r.id}
                  rule={r}
                  disabledAll={Boolean(rules && !rules.enabled)}
                  onChanged={() => void loadCustomRules()}
                />
              ))}
            </ul>
          )}

          <form onSubmit={(e) => void addCustomRule(e)} className="glass-well rounded-lg p-3.5 space-y-3">
            <h3 className="text-xs font-semibold text-[#DAE3EE]">Add custom rule</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              <div>
                <label htmlFor="custom-rule-service" className="block text-xs text-[#A3ACB6] mb-1">Service</label>
                <input
                  id="custom-rule-service"
                  type="text"
                  required
                  value={ruleService}
                  onChange={(e) => setRuleService(e.target.value)}
                  placeholder="e.g. github"
                  className="ui-input w-full px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="custom-rule-method" className="block text-xs text-[#A3ACB6] mb-1">Method</label>
                <select
                  id="custom-rule-method"
                  value={ruleMethod}
                  onChange={(e) => setRuleMethod(e.target.value)}
                  className="ui-input w-full px-2.5 py-1.5 text-xs font-mono"
                >
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                  <option value="PATCH">PATCH</option>
                  <option value="DELETE">DELETE</option>
                  <option value="GET">GET</option>
                  <option value="*">ANY (*)</option>
                </select>
              </div>
              <div>
                <label htmlFor="custom-rule-path" className="block text-xs text-[#A3ACB6] mb-1">Path prefix</label>
                <input
                  id="custom-rule-path"
                  type="text"
                  required
                  value={rulePathPrefix}
                  onChange={(e) => setRulePathPrefix(e.target.value)}
                  placeholder="/v1/admin/"
                  className="ui-input w-full px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="custom-rule-severity" className="block text-xs text-[#A3ACB6] mb-1">Severity</label>
                <select
                  id="custom-rule-severity"
                  value={ruleSeverity}
                  onChange={(e) => setRuleSeverity(e.target.value as "high" | "critical" | "medium")}
                  className="ui-input w-full px-2.5 py-1.5 text-xs"
                >
                  <option value="high">High risk</option>
                  <option value="critical">Critical</option>
                  <option value="medium">Medium risk</option>
                </select>
              </div>
            </div>
            <div>
              <label htmlFor="custom-rule-summary" className="block text-xs text-[#A3ACB6] mb-1">Summary</label>
              <input
                id="custom-rule-summary"
                type="text"
                required
                value={ruleSummary}
                onChange={(e) => setRuleSummary(e.target.value)}
                placeholder="e.g. Modify production webhooks"
                className="ui-input w-full px-2.5 py-1.5 text-xs"
              />
            </div>
            {ruleError && <p role="alert" className="text-xs text-[#FFB4AB]">{ruleError}</p>}
            <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
              <button type="submit" disabled={ruleBusy || !ruleService.trim() || !ruleSummary.trim()} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
                {ruleBusy ? "Adding…" : "Add rule"}
              </button>
            </div>
          </form>
        </div>
      </details>

      </>}
    </div>
  );
}
