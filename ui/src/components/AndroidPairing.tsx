// Pairs the native Android approver app: 6-digit code, pairing code, confirm on the phone, done.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api.js";
import { CopyButton } from "./CopyButton.js";
import { CheckCircle2, Smartphone } from "./icons.js";
import { CodeField } from "./TotpCodeField.js";

type KeyType = "webauthn" | "ecdsa_p256";

export interface ApproverStatus {
  available: boolean;
  vapid_public_key: string | null;
  approver: {
    label: string;
    created_at: number;
    verified: boolean;
    lock_screen_detail: "full" | "minimal";
    push_problem: boolean;
    key_type: KeyType;
    push_transport: "webpush" | "unifiedpush" | "none";
  } | null;
  pending_approver: { label: string; created_at: number; expires_at: number; key_type: KeyType } | null;
}

interface PairCode {
  code: string;
  expires_at: number;
  server_url: string;
}

const POLL_MS = 3000;
const PAIR_CODE_TTL_SEC = 600;

export const isNative = (phone: { key_type: KeyType } | null | undefined) => phone?.key_type === "ecdsa_p256";

/** The Android phone that has used a pairing code but has not been confirmed yet, if any. */
export function unconfirmedAndroid(s: ApproverStatus | null): { label: string; created_at: number; expires_at: number | null } | null {
  if (s?.pending_approver && isNative(s.pending_approver)) return s.pending_approver;
  // With no working phone to protect, the server saves the new one directly, without a deadline.
  if (s?.approver && isNative(s.approver) && !s.approver.verified) return { ...s.approver, expires_at: null };
  return null;
}

/** The web app phone that is saved but has not passed its test yet, if any. */
export function unconfirmedWebPhone(s: ApproverStatus | null): { label: string; created_at: number; expires_at: number | null } | null {
  if (s?.pending_approver) return isNative(s.pending_approver) ? null : s.pending_approver;
  if (s?.approver && !isNative(s.approver) && !s.approver.verified) return { ...s.approver, expires_at: null };
  return null;
}

/** True when a confirmed Android phone is in place that was not there, or not confirmed, before. */
function newPhoneConfirmed(before: ApproverStatus, current: ApproverStatus): boolean {
  if (!current.approver?.verified || !isNative(current.approver)) return false;
  return !(before.approver?.verified && isNative(before.approver) && before.approver.created_at === current.approver.created_at);
}

function pairError(err: unknown): string {
  if (!(err instanceof ApiError)) return "Could not reach the server. Check your connection and try again.";
  if (err.message === "Invalid TOTP code") return "That 6-digit code is not right. Use the newest one from your authenticator app.";
  if (err.status === 423) return "Too many wrong codes. Wait 15 minutes, then try again.";
  return err.message;
}

export function clock(sec: number): string {
  return `${String(Math.floor(sec / 60)).padStart(2, "0")}:${String(sec % 60).padStart(2, "0")}`;
}

/** Keeps the phone status fresh while `active`. Returns true while the server cannot be reached. */
export function useStatusPolling(active: boolean, onStatus: (s: ApproverStatus) => void): boolean {
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let inFlight = false;
    const timer = window.setInterval(async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const next = await api<ApproverStatus>("/api/approvers");
        if (stopped) return;
        onStatus(next);
        setOffline(false);
      } catch {
        if (!stopped) setOffline(true);
      } finally {
        inFlight = false;
      }
    }, POLL_MS);
    return () => {
      stopped = true;
      window.clearInterval(timer);
      setOffline(false);
    };
  }, [active, onStatus]);
  return offline;
}

/** The Android app cannot be downloaded yet. Pairing stays open for people testing it. */
export function ComingSoonBadge() {
  return <span className="rounded-md bg-[#222B33] px-2 py-0.5 text-xs font-normal text-[#FFB95F]">Coming soon</span>;
}

/** Shown while the paired Android app has notifications turned off. */
export function NotificationsOffNote({ available }: { available: boolean }) {
  return (
    <p className="text-sm text-[#FFB95F]">
      {available
        ? "Notifications are off on this phone. Turn them on in the app, or you only see requests while it is open."
        : "This server does not send notifications. You only see requests while the app is open."}
    </p>
  );
}

export function OfflineNote({ show }: { show: boolean }) {
  return show ? <p role="alert" className="text-xs text-[#FFB4AB]">Could not check on the phone. Still trying…</p> : null;
}

const FOOTER = "flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3";

/** Shown after the phone used the code, until it is confirmed on the phone itself. */
export function ConfirmOnPhone({ phone, replaces, now, offline, onNewCode, onNotMine }: {
  phone: { label: string; expires_at: number | null };
  replaces: string | null;
  now: number;
  offline: boolean;
  onNewCode: () => void;
  onNotMine: () => void;
}) {
  return (
    <div className="glass-well rounded-lg p-4 space-y-3">
      <div role="status" className="space-y-1">
        <p className="flex items-center gap-2 text-sm font-semibold text-[#DAE3EE]">
          <Smartphone aria-hidden="true" className="h-4 w-4 shrink-0 text-[#FFB95F]" />
          Almost done: confirm on {phone.label || "your phone"}
        </p>
        <p className="text-sm text-[#A3ACB6]">
          On the phone, tap {replaces ? "“Replace phone”" : "“Confirm”"} and use your fingerprint, face or PIN. It cannot approve anything until then.
        </p>
      </div>
      {replaces && <p className="text-sm text-[#A3ACB6]">{replaces} keeps working until you confirm.</p>}
      {phone.expires_at !== null && (
        <p className="text-xs text-[#A3ACB6]">
          Time left to confirm: <span className="font-mono tabular-nums text-[#DAE3EE]">{clock(Math.max(0, phone.expires_at - now))}</span>
        </p>
      )}
      <OfflineNote show={offline} />
      <div className={FOOTER}>
        <button type="button" onClick={onNotMine} className="ui-btn-danger mr-auto px-3 py-1.5 text-xs">Not my phone</button>
        <button type="button" onClick={onNewCode} className="ui-btn-secondary px-3 py-1.5 text-xs">Start again</button>
      </div>
    </div>
  );
}

export function AndroidPairing({ status, now, onStatus, onClose, onNotMine }: {
  status: ApproverStatus;
  /** Server time in seconds, ticking. */
  now: number;
  onStatus: (s: ApproverStatus) => void;
  onClose: () => void;
  onNotMine: () => void;
}) {
  const [totp, setTotp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [issued, setIssued] = useState<{ pair: PairCode; before: ApproverStatus } | null>(null);
  const [phonePaired, setPhonePaired] = useState(false);
  const heading = useRef<HTMLParagraphElement>(null);

  // Only a phone that was not already waiting when the code was made counts as the new one.
  const waiting = unconfirmedAndroid(status);
  const newPhone = issued && waiting && waiting.created_at !== unconfirmedAndroid(issued.before)?.created_at ? waiting : null;
  const done = issued !== null && newPhoneConfirmed(issued.before, status);
  const left = issued ? Math.min(PAIR_CODE_TTL_SEC, Math.max(0, issued.pair.expires_at - now)) : 0;
  const stage = !issued ? "start" : done ? "done" : newPhone ? "confirm" : phonePaired ? "lapsed" : left > 0 ? "code" : "expired";

  // Keep checking after the code expires: the phone may have used it in the last second.
  const offline = useStatusPolling(issued !== null && stage !== "done" && stage !== "lapsed", onStatus);

  useEffect(() => {
    if (newPhone) setPhonePaired(true);
  }, [newPhone]);

  // The button that was just pressed is gone in the next stage, so keep keyboard users in place.
  useEffect(() => {
    if (stage !== "start" && document.activeElement === document.body) heading.current?.focus();
  }, [stage]);

  const restart = useCallback(() => {
    setIssued(null);
    setPhonePaired(false);
    setTotp("");
    setError("");
  }, []);

  async function createCode(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const before = await api<ApproverStatus>("/api/approvers");
      const pair = await api<PairCode>("/api/approvers/pair-code", { method: "POST", body: JSON.stringify({ totp_code: totp }) });
      onStatus(before);
      setIssued({ pair, before });
    } catch (err) {
      setError(pairError(err));
    } finally {
      setTotp(""); // each 6-digit code works once
      setBusy(false);
    }
  }

  const current = (issued?.before ?? status).approver;
  const currentName = current ? current.label || "Your current phone" : null;
  const title = "text-sm font-semibold text-[#DAE3EE]";

  if (stage === "start") {
    return (
      <form onSubmit={(e) => void createCode(e)} className="glass-well rounded-lg p-4 space-y-3">
        <p className={`flex flex-wrap items-center gap-2 ${title}`}>Pair the Android app <ComingSoonBadge /></p>
        <p className="text-sm text-[#A3ACB6]">The app is not available to download yet. If you are testing it, you get a pairing code to type into the app.</p>
        {current?.verified && (
          <p className="text-sm text-[#FFB95F]">
            The new phone replaces {currentName}, which stops approving{isNative(current) ? "" : " and getting notifications"} once you confirm.
          </p>
        )}
        {current && !current.verified && <p className="text-sm text-[#FFB95F]">The new phone replaces {currentName}, which is not finished setting up.</p>}
        {error && <p role="alert" className="text-xs text-[#FFB4AB]">{error}</p>}
        <div className={FOOTER}>
          <span className="w-full sm:w-auto sm:mr-auto text-xs text-[#A3ACB6]">Enter a fresh 6-digit code to continue.</span>
          <CodeField value={totp} onChange={setTotp} />
          <button type="button" onClick={onClose} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
          <button disabled={busy || totp.length !== 6} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
            {busy ? "Creating…" : "Create pairing code"}
          </button>
        </div>
      </form>
    );
  }

  if (stage === "confirm" && newPhone) {
    return <ConfirmOnPhone phone={newPhone} replaces={current?.verified ? currentName : null} now={now} offline={offline} onNewCode={restart} onNotMine={onNotMine} />;
  }

  if (stage === "done") {
    return (
      <div className="glass-well rounded-lg p-4 space-y-3">
        <div role="status" className="space-y-1">
          <p ref={heading} tabIndex={-1} className={`flex items-center gap-2 ${title}`}>
            <CheckCircle2 aria-hidden="true" className="h-4 w-4 shrink-0 text-[#4BE277]" />
            {status.approver?.label || "Your phone"} can now approve requests
          </p>
          {current?.verified && <p className="text-sm text-[#A3ACB6]">The phone you used before can no longer approve.</p>}
        </div>
        {status.approver?.push_transport === "none" && <NotificationsOffNote available={status.available} />}
        <div className={FOOTER}>
          <button type="button" onClick={onClose} className="ui-btn-primary px-3 py-1.5 text-xs">Done</button>
        </div>
      </div>
    );
  }

  if (stage === "expired" || stage === "lapsed" || !issued) {
    return (
      <div className="glass-well rounded-lg p-4 space-y-3">
        <div role="alert" className="space-y-1">
          <p ref={heading} tabIndex={-1} className={title}>{stage === "lapsed" ? "The phone was not confirmed" : "This pairing code has expired"}</p>
          <p className="text-sm text-[#A3ACB6]">
            {stage === "lapsed" ? "Setup ran out of time or was cancelled." : "Codes work for 10 minutes."} The new phone was not added. Create a new code to try again.
          </p>
        </div>
        <div className={FOOTER}>
          <button type="button" onClick={onClose} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
          <button type="button" onClick={restart} className="ui-btn-primary px-3 py-1.5 text-xs">Create a new code</button>
        </div>
      </div>
    );
  }

  return (
    <div className="glass-well rounded-lg p-4 space-y-4">
      <div className="space-y-1">
        <p ref={heading} tabIndex={-1} className={title}>Type this code into the app</p>
        <p className="text-sm text-[#A3ACB6]">Open NoOops on your Android phone, enter the code and tap “Pair this phone”.</p>
      </div>
      <div className="space-y-2 text-center">
        <p className="select-all whitespace-nowrap font-mono text-4xl tracking-[0.08em] text-[#DAE3EE] sm:text-5xl">{issued.pair.code}</p>
        <p className="text-sm text-[#A3ACB6]">
          Expires in <span className="font-mono tabular-nums text-[#DAE3EE]">{clock(left)}</span>
        </p>
      </div>
      <div className="space-y-1">
        <p className="text-xs text-[#A3ACB6]">Server address in the app must be</p>
        <p className="select-all break-all font-mono text-sm text-[#DAE3EE]">{issued.pair.server_url}</p>
      </div>
      <p role="status" className="text-sm text-[#A3ACB6]">Waiting for the phone…</p>
      <OfflineNote show={offline} />
      <div className={FOOTER}>
        <button type="button" onClick={onClose} className="ui-btn-secondary px-3 py-1.5 text-xs">Close</button>
        <CopyButton sensitive text={issued.pair.code} label="Copy code" className="ui-btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs" />
      </div>
    </div>
  );
}
