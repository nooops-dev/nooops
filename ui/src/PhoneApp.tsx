// The phone's approval screen: /approve/<approval id> (opened from a notification) and /phone.
// It signs in with the approver credential this phone got at setup, not the dashboard session.
import { useCallback, useEffect, useRef, useState } from "react";
import { sanitizeDisplayText, sanitizeSingleLineText } from "@nooops/shared";
import { ApiError } from "./api.js";
import { deriveApprovalPatternPrefix, PendingCard, type Approval, type PhoneDecider } from "./components/ApprovalsPanel.js";
import { Shield } from "./components/icons.js";
import { NoOopsLockup } from "./components/NoOopsLogo.js";
import { getAssertion, passkeyErrorMessage, phoneApi, type AssertionRequest } from "./passkey.js";

const REFRESH_MS = 3000;

export function phoneRouteId(pathname: string): string | null | undefined {
  if (pathname === "/phone") return null;
  const match = /^\/approve\/(apr_[A-Za-z0-9_-]{1,64})$/.exec(pathname);
  return match ? match[1]! : undefined;
}

const OUTCOME: Record<string, string> = {
  approved: "Approved. The agent can continue.",
  consumed: "Approved and sent.",
  denied: "Denied. Nothing was sent.",
  paused: "Device paused for one hour. Its risky requests are blocked without asking you.",
  revoked: "Device revoked. It has no access until you connect it again.",
  expired: "This request ran out of time. Nothing was sent.",
};

function sanitizeApprovalItem(a: Approval): Approval {
  return {
    ...a,
    device_name: sanitizeSingleLineText(a.device_name),
    agent_label: sanitizeSingleLineText(a.agent_label),
    scope: sanitizeSingleLineText(a.scope),
    service: sanitizeSingleLineText(a.service),
    method: sanitizeSingleLineText(a.method),
    host: sanitizeSingleLineText(a.host),
    path: sanitizeSingleLineText(a.path),
    derived_path_prefix: deriveApprovalPatternPrefix(a),
    query_summary: sanitizeDisplayText(a.query_summary),
    body_summary: sanitizeDisplayText(a.body_summary),
    summary: sanitizeSingleLineText(a.summary),
  };
}

export default function PhoneApp({ focusId }: { focusId: string | null }) {
  const [items, setItems] = useState<Approval[] | null>(null);
  const [signedOut, setSignedOut] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [outcome, setOutcome] = useState("");
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  const skew = useRef(0);
  const checkedFocus = useRef(false);
  // Passkey challenges are fetched ahead of time so the Face ID prompt opens straight from the tap.
  const challenges = useRef(new Map<string, { value: AssertionRequest; at: number }>());
  const patternChallenges = useRef(new Map<string, { value: AssertionRequest; at: number }>());
  const fetching = useRef(new Set<string>());
  const fetchingPattern = useRef(new Set<string>());

  const prepareChallenge = useCallback((id: string, wantPattern: boolean) => {
    const store = wantPattern ? patternChallenges.current : challenges.current;
    const inflight = wantPattern ? fetchingPattern.current : fetching.current;
    const have = store.get(id);
    if ((have && Date.now() - have.at < 80_000) || inflight.has(id)) return; // server challenges last 2 minutes
    inflight.add(id);
    phoneApi<AssertionRequest>(`/approvals/${encodeURIComponent(id)}/challenge`, {
      method: "POST",
      ...(wantPattern ? { body: { allow_pattern_minutes: 15 } } : {}),
    })
      .then((value) => store.set(id, { value, at: Date.now() }))
      .catch(() => undefined)
      .finally(() => inflight.delete(id));
  }, []);

  const prepareChallenges = useCallback((list: Approval[]) => {
    const ids = new Set(list.map((a) => a.id));
    for (const id of challenges.current.keys()) if (!ids.has(id)) challenges.current.delete(id);
    for (const id of patternChallenges.current.keys()) if (!ids.has(id)) patternChallenges.current.delete(id);
    for (const a of list) {
      prepareChallenge(a.id, false);
      if (a.severity !== "critical") prepareChallenge(a.id, true);
    }
  }, [prepareChallenge]);

  const load = useCallback(async () => {
    try {
      const res = await phoneApi<{ now: number; approvals: Approval[] }>("/approvals");
      skew.current = res.now - Math.floor(Date.now() / 1000);
      const cleanApprovals = res.approvals.map(sanitizeApprovalItem);
      setItems(cleanApprovals);
      setLoadError("");
      prepareChallenges(cleanApprovals);
      // Opened from a notification for a request that is no longer waiting: say what happened to it.
      if (focusId && !checkedFocus.current && !cleanApprovals.some((a) => a.id === focusId)) {
        checkedFocus.current = true;
        try {
          const one = await phoneApi<{ approval: Approval }>(`/approvals/${encodeURIComponent(focusId)}`);
          setOutcome(OUTCOME[one.approval.state] ?? "");
        } catch {
          setOutcome("That request is no longer available.");
        }
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setSignedOut(true);
      else setLoadError("Could not reach NoOops. Check your connection.");
    }
  }, [focusId, prepareChallenges]);

  useEffect(() => {
    document.title = "Approvals · NoOops";
    void load();
    const refresh = window.setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, REFRESH_MS);
    const tick = window.setInterval(() => setNow(Math.floor(Date.now() / 1000) + skew.current), 1000);
    const onVisible = () => document.visibilityState === "visible" && void load();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(refresh);
      window.clearInterval(tick);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load]);

  const decider: PhoneDecider = {
    preparePattern: (id, enabled) => {
      if (enabled) prepareChallenge(id, true);
    },
    approve: async (id, options) => {
      try {
        const wantPattern = options?.allow_pattern_minutes === 15;
        const store = wantPattern ? patternChallenges.current : challenges.current;
        const ready = store.get(id);
        store.delete(id); // each challenge works once
        const encodedId = encodeURIComponent(id);
        const currentItem = (items ?? []).find((a) => a.id === id);
        // Keep the user gesture intact on iOS Safari by preferring pre-fetched challenge.
        const challenge = ready && Date.now() - ready.at < 110_000
          ? ready.value
          : await phoneApi<AssertionRequest>(`/approvals/${encodedId}/challenge`, {
              method: "POST",
              ...(wantPattern ? { body: { allow_pattern_minutes: 15 } } : {}),
            });
        const assertion = await getAssertion(challenge);
        await phoneApi(`/approvals/${encodedId}/approve`, {
          method: "POST",
          body: {
            ...assertion,
            ...(currentItem?.request_hash ? { request_hash: currentItem.request_hash } : {}),
            ...(options?.allow_pattern_minutes ? { allow_pattern_minutes: options.allow_pattern_minutes } : {}),
          },
        });
        setOutcome(OUTCOME.approved!);
      } catch (err) {
        throw new Error(passkeyErrorMessage(err));
      }
    },
    deny: async (id) => {
      try {
        await phoneApi(`/approvals/${encodeURIComponent(id)}/deny`, { method: "POST" });
        setOutcome(OUTCOME.denied!);
      } catch (err) {
        throw new Error(err instanceof ApiError ? err.message : "Could not reach NoOops. Nothing changed.");
      }
    },
    pauseDevice: async (id) => {
      try {
        await phoneApi(`/approvals/${encodeURIComponent(id)}/quiet-deny`, { method: "POST" });
        setOutcome(OUTCOME.paused!);
      } catch (err) {
        throw new Error(err instanceof ApiError ? err.message : "Could not reach NoOops. Nothing changed.");
      }
    },
    revokeDevice: async (id) => {
      try {
        await phoneApi(`/approvals/${encodeURIComponent(id)}/revoke-device`, { method: "POST" });
        setOutcome(OUTCOME.revoked!);
      } catch (err) {
        throw new Error(err instanceof ApiError ? err.message : "Could not reach NoOops. Nothing changed.");
      }
    },
  };

  const pending = (items ?? [])
    .filter((a) => a.state === "pending" && a.expires_at >= now)
    .sort((a, b) => Number(b.id === focusId) - Number(a.id === focusId));

  return (
    <div className="min-h-dvh bg-[#0B141C] text-[#DAE3EE]">
      <header className="sticky top-0 z-30 bg-[#0B141C] flex items-center justify-between gap-3 border-b border-[#29313A] px-4 py-3">
        <NoOopsLockup className="h-5 w-auto" />
        <a href="/" className="inline-flex min-h-[36px] items-center px-2.5 py-1.5 text-xs text-[#A3ACB6] underline hover:text-[#DAE3EE]">Dashboard</a>
      </header>
      <main className="mx-auto max-w-xl p-4 space-y-4">
        <h1 className="font-headline text-2xl text-[#DAE3EE]">Waiting for you</h1>
        {outcome && (
          <div role="status" className="glass-well flex items-start justify-between gap-3 rounded-lg px-3 py-2 text-sm text-[#DAE3EE]">
            <p className="min-w-0 flex-1">{outcome}</p>
            <button
              type="button"
              onClick={() => setOutcome("")}
              aria-label="Dismiss status message"
              className="shrink-0 min-h-[28px] min-w-[28px] rounded px-1.5 text-xs text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#DAE3EE]"
            >
              ×
            </button>
          </div>
        )}
        {loadError && <p role="alert" className="text-sm text-[#FFB4AB]">{loadError}</p>}
        {signedOut ? (
          <section className="glass-panel rounded-xl p-4 space-y-3">
            <p className="text-sm text-[#DAE3EE]">This phone is not set up for approvals.</p>
            <p className="text-xs text-[#A3ACB6]">Sign in, then open Access → Approval rules → Phone approval on this phone.</p>
            <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
              <a href="/login" className="ui-btn-primary inline-flex min-h-[44px] items-center justify-center px-4 py-2 text-sm">Sign in</a>
            </div>
          </section>
        ) : items === null ? (
          <p className="text-sm text-[#A3ACB6]">Loading…</p>
        ) : pending.length === 0 ? (
          <div className="glass-panel rounded-xl p-4 space-y-2">
            <div className="flex items-center gap-3">
              <Shield aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
              <p className="text-sm font-semibold text-[#DAE3EE]">Nothing is waiting.</p>
            </div>
            <p className="text-xs text-[#A3ACB6]">You will get a notification when an agent needs your approval.</p>
          </div>
        ) : (
          <ul className="space-y-3" aria-live="polite">
            {pending.map((item) => (
              <PendingCard key={item.id} item={item} now={now} onDone={() => void load()} phone={decider} />
            ))}
          </ul>
        )}
        <p className="text-xs text-[#A3ACB6]">Approving confirms with a passkey protected by your device biometrics or PIN. If you do nothing, the request stays blocked.</p>
      </main>
    </div>
  );
}
