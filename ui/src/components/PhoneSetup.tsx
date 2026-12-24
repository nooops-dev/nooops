import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api.js";
import {
  createPasskey,
  devicePasskeyReady,
  getAssertion,
  isIos,
  isStandalone,
  passkeyErrorMessage,
  phoneApi,
  phoneApprovalSupported,
  subscribeToPush,
  unsubscribeFromPush,
  type AssertionRequest,
  type EnrollOptions,
} from "../passkey.js";
import {
  AndroidPairing, ComingSoonBadge, ConfirmOnPhone, NotificationsOffNote, OfflineNote, clock, isNative, unconfirmedAndroid, unconfirmedWebPhone,
  useStatusPolling, type ApproverStatus,
} from "./AndroidPairing.js";
import { Check, ChevronDown, Smartphone } from "./icons.js";
import { CodeField } from "./TotpCodeField.js";

type PushSub = { endpoint: string; keys: { p256dh: string; auth: string } };

const BADGE = "font-mono text-[11px] px-2 py-0.5 rounded-sm bg-[#182028] border border-[#29313A]";

function Step({ n, title, done, children }: { n: number; title: string; done: boolean; children: React.ReactNode }) {
  return (
    <li className="glass-well rounded-lg p-4 space-y-3">
      <p className="flex items-center gap-2 text-sm font-semibold text-[#DAE3EE]">
        <span className={`${BADGE} ${done ? "text-[#4BE277]" : "text-[#B5C1CF]"}`}>{done ? <Check className="h-3 w-3" aria-label="Done" /> : n}</span>
        {title}
      </p>
      {children}
    </li>
  );
}

const TEST_WINDOW_SEC = 900; // the server keeps a replacement phone this long

function TimeLeft({ until, now }: { until: number | null; now: number }) {
  if (until === null) return null;
  return (
    <p className="text-xs text-[#A3ACB6]">
      Time left for the test: <span className="font-mono tabular-nums text-[#DAE3EE]">{clock(Math.min(TEST_WINDOW_SEC, Math.max(0, until - now)))}</span>
    </p>
  );
}

// Setting up the phone in use again replaces its access at once, before the test passes. The server
// cannot tell it is the same phone, so this browser remembers which setup it gave up.
const GAVE_UP_KEY = "nooops-phone-gave-up";

function readGaveUp(): number | null {
  try {
    return Number(localStorage.getItem(GAVE_UP_KEY)) || null;
  } catch {
    return null;
  }
}

function saveGaveUp(createdAt: number): void {
  try {
    localStorage.setItem(GAVE_UP_KEY, String(createdAt));
  } catch {
    // Storage is off: the message is right until the page is reloaded.
  }
}

/** Whether this browser is the confirmed phone that approves requests now. */
async function isPhoneInUse(): Promise<boolean> {
  try {
    return (await phoneApi<{ verified: boolean }>("/me")).verified;
  } catch {
    return false;
  }
}

/** `now` is server time in seconds, ticking. */
export function PhoneSetup({ now }: { now: number }) {
  const [status, setStatus] = useState<ApproverStatus | null>(null);
  const [approversErr, setApproversErr] = useState("");
  const [prepareErr, setPrepareErr] = useState("");
  const [sub, setSub] = useState<PushSub | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [replacing, setReplacing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [pairingAndroid, setPairingAndroid] = useState(false);
  // Whether the web app phone that still has to pass its test is this browser. Null until known.
  const [testHere, setTestHere] = useState<boolean | null>(null);
  const [gaveUp, setGaveUp] = useState(readGaveUp);
  const [resettingUp, setResettingUp] = useState(false); // about to set up the phone in use again
  const [lapsed, setLapsed] = useState<"here" | "elsewhere" | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await api<ApproverStatus>("/api/approvers"));
      setApproversErr("");
    } catch (err) {
      setApproversErr(err instanceof ApiError ? err.message : "Could not load phone approval status.");
    }
  }, []);
  useEffect(() => void load(), [load]);

  // Phones only show the passkey prompt straight after a tap. Anything the prompt needs
  // from the server is therefore fetched ahead of time, never between the tap and the prompt.
  const enrollOptions = useRef<{ value: EnrollOptions; at: number } | null>(null);
  const verifyChallenge = useRef<{ value: AssertionRequest; at: number } | null>(null);
  const [prepared, setPrepared] = useState(0);
  const [retry, setRetry] = useState(0);
  const [deviceReady, setDeviceReady] = useState(true);
  useEffect(() => void devicePasskeyReady().then(setDeviceReady), []);

  const needEnroll = Boolean(status?.available && sub !== null);
  const waitingWeb = unconfirmedWebPhone(status);
  const waitingWebId = waitingWeb?.created_at ?? null;
  const needVerify = Boolean(status?.available && waitingWeb && testHere && !replacing);

  // Ask the server which phone this browser is. Only the new phone may run the test: a test run
  // by the phone already in use would confirm that one again and drop the new one.
  useEffect(() => {
    if (waitingWebId === null) {
      setTestHere(null);
      return;
    }
    let stopped = false;
    phoneApi<{ verified: boolean; key_type: string }>("/me").then(
      (me) => {
        if (stopped) return;
        const here = !me.verified && me.key_type === "webauthn";
        setTestHere(here);
        if (!here) setPrepareErr(""); // on the new phone, preparing the test clears it
      },
      (err) => {
        if (stopped) return;
        if (err instanceof ApiError && err.status === 401) {
          setTestHere(false);
          setPrepareErr("");
        } else setPrepareErr("Could not check which phone this is. Check your connection and retry.");
      },
    );
    return () => {
      stopped = true;
    };
  }, [waitingWebId, retry]);

  // Say so when a replacement runs out of time, instead of silently showing the old phone again.
  const lastReplacement = useRef<{ oldPhone: number; here: boolean } | null>(null);
  const turnedAway = useRef<number | null>(null); // cancelled from this browser, so it did not run out of time
  useEffect(() => {
    if (!status) return;
    if (status.pending_approver) {
      lastReplacement.current =
        !isNative(status.pending_approver) && status.approver && status.pending_approver.created_at !== turnedAway.current ? { oldPhone: status.approver.created_at, here: testHere === true } : null;
      setLapsed(null);
      return;
    }
    const last = lastReplacement.current;
    lastReplacement.current = null;
    if (last && status.approver?.created_at === last.oldPhone) setLapsed(last.here ? "here" : "elsewhere");
  }, [status, testHere]);

  useEffect(() => {
    if (!needEnroll && !needVerify) return;
    let stopped = false;
    const prepare = async () => {
      try {
        if (needEnroll) enrollOptions.current = { value: await api<EnrollOptions>("/api/approvers/enroll/options", { method: "POST" }), at: Date.now() };
        if (needVerify) verifyChallenge.current = { value: await phoneApi<AssertionRequest>("/verify/challenge", { method: "POST" }), at: Date.now() };
        if (!stopped) {
          setPrepareErr("");
          setPrepared((n) => n + 1);
        }
      } catch (err) {
        if (!stopped) {
          setPrepareErr(err instanceof ApiError ? err.message : "Could not prepare passkey challenge. Check your connection and retry.");
        }
      }
    };
    void prepare();
    const timer = window.setInterval(() => void prepare(), 200_000); // server challenges last 5 minutes
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [needEnroll, needVerify, retry]);
  const fresh = <T,>(slot: { value: T; at: number } | null): T | null => (slot && Date.now() - slot.at < 280_000 ? slot.value : null);

  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    setNote("");
    try {
      await action();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : passkeyErrorMessage(err).replace(" Nothing was approved.", ""));
      setRetry((n) => n + 1); // get a new challenge ready for the next tap
    } finally {
      setBusy(false);
    }
  }

  const turnOnNotifications = () =>
    run(async () => {
      if (!status?.vapid_public_key) throw new Error("Phone approval is not available yet.");
      setSub(await subscribeToPush(status.vapid_public_key));
    });

  const savePhone = () =>
    run(async () => {
      if (!sub) return;
      const options = fresh(enrollOptions.current);
      if (!options) throw new Error("Still getting ready. Wait a moment and tap again.");
      enrollOptions.current = null; // each challenge works once
      const passkey = await createPasskey(options).finally(() => setPrepared((n) => n + 1));
      const label = isIos() ? "iPhone" : /Android/.test(navigator.userAgent) ? "Android phone" : "This device";
      const inUse = status?.approver?.verified && (await isPhoneInUse()) ? status.approver.created_at : null;
      await api("/api/approvers/enroll", { method: "POST", body: JSON.stringify({ totp_code: code, label, subscription: sub, passkey }) });
      if (inUse !== null) {
        saveGaveUp(inUse);
        setGaveUp(inUse);
      }
      setCode("");
      setSub(null);
      setReplacing(false);
      await load();
      setRetry((n) => n + 1); // this browser is the new phone now, so check again
    });

  const runTest = () =>
    run(async () => {
      const challenge = fresh(verifyChallenge.current);
      if (!challenge) throw new Error("Still getting ready. Wait a moment and tap again.");
      verifyChallenge.current = null;
      const assertion = await getAssertion(challenge);
      try {
        await phoneApi("/verify", { method: "POST", body: assertion });
        // The server notifies the phone in use, which is this one only after the check above.
        await api("/api/approvers/test", { method: "POST" });
        setNote("This phone is ready. A test notification was sent as well.");
      } finally {
        await load(); // the phone can be confirmed even when the notification failed
      }
    });

  const sendTest = () =>
    run(async () => {
      await api("/api/approvers/test", { method: "POST" });
      setNote("Test notification sent.");
      await load();
    });

  const setDetail = (minimal: boolean) =>
    run(async () => {
      await api("/api/approvers", { method: "PATCH", body: JSON.stringify({ lock_screen_detail: minimal ? "minimal" : "full" }) });
      await load();
    });

  const removePhone = () =>
    run(async () => {
      await api("/api/approvers", { method: "DELETE", body: JSON.stringify({ totp_code: code }) });
      await unsubscribeFromPush();
      setSub(null);
      setCode("");
      setRemoving(false);
      await load();
    });

  // This browser was the phone in use until it was set up again, so it cannot approve for now.
  const samePhone = Boolean(status?.approver?.verified && status.approver.created_at === gaveUp);

  const rejectWaiting = () =>
    run(async () => {
      const here = waitingWeb !== null && testHere === true;
      turnedAway.current = status?.pending_approver?.created_at ?? null;
      lastReplacement.current = null;
      await api("/api/approvers/pending", { method: "DELETE" });
      // The phone in use shares its notifications with the setup that is cancelled here.
      if (here && !samePhone) await unsubscribeFromPush().catch(() => undefined);
      setPairingAndroid(false);
      setNote(!here
          ? "That phone was turned away. If it was the phone you already use, set it up again on the phone."
          : samePhone ? "Setup cancelled." : "Setup cancelled. The phone you used before still works.");
      await load();
    });

  const approver = status?.approver ?? null;
  const ready = Boolean(approver?.verified);
  const supported = phoneApprovalSupported();
  const needsHomeScreen = isIos() && !isStandalone();
  const native = isNative(approver);
  const notificationsOff = native && approver?.push_transport === "none";
  const pushProblem = Boolean(approver?.push_problem) && !notificationsOff;
  // A phone that used a pairing code before this page was opened, still to be confirmed.
  const waitingAndroid = pairingAndroid ? null : unconfirmedAndroid(status);
  const offline = useStatusPolling(!pairingAndroid && (waitingAndroid !== null || waitingWeb !== null), setStatus);
  const waitingPhone = waitingAndroid ?? waitingWeb;
  const testing = Boolean(waitingWeb) && !replacing;
  const needsSetupAgain = samePhone && !waitingPhone;
  const showSteps = status?.available && !pairingAndroid && !waitingAndroid && (!approver || replacing || (testing && testHere));
  const startAndroid = () => {
    setPairingAndroid(true);
    setLapsed(null);
    setReplacing(false);
    setRemoving(false);
    setSub(null);
    setCode("");
    setError("");
    setNote("");
  };
  const startRemoving = () => {
    setPairingAndroid(false);
    setRemoving(true);
    setLapsed(null);
    setError("");
    setNote("");
    setCode("");
  };

  const startReplacing = () => {
    setReplacing(true);
    setResettingUp(false);
    void isPhoneInUse().then(setResettingUp);
    setLapsed(null);
    setNote("");
    setError("");
    setCode("");
  };

  return (
    <details className="group rounded-xl border border-[#29313A] glass-panel p-4 sm:p-5">
      <summary className="flex cursor-pointer list-none select-none items-center gap-3 group-open:border-b group-open:border-white/10 group-open:pb-3">
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2 font-semibold">
            Phone approval
            {status && (
              <span className={`${BADGE} ${ready && !pushProblem && !needsSetupAgain ? "text-[#4BE277]" : approver ? "text-[#FFB95F]" : "text-[#B5C1CF]"}`}>
                {ready ? (pushProblem || needsSetupAgain ? "NEEDS ATTENTION" : "ON") : approver ? "FINISH SETUP" : "NOT SET UP"}
              </span>
            )}
          </span>
          <span className="mt-0.5 block text-xs text-[#A3ACB6]">Beta. Approve requests from your phone, protected by your fingerprint, face or PIN.</span>
        </span>
        <ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform group-open:rotate-180" />
      </summary>

      <div className="mt-4 space-y-3">
        {status === null ? (
          approversErr ? (
            <div role="alert" className="flex flex-wrap items-center gap-2 text-sm text-[#FFB4AB]">
              <span>{approversErr}</span>
              <button type="button" onClick={() => void load()} className="ui-btn-secondary px-2.5 py-1 text-xs">Retry</button>
            </div>
          ) : (
            <p className="text-sm text-[#A3ACB6]">Loading…</p>
          )
        ) : (
          <>
            {!status.available && !pairingAndroid && !native && (
              <p className="text-sm text-[#A3ACB6]">
                Phone approval in the web app is not switched on for this server yet. You can approve here with your 6-digit code.
              </p>
            )}
            {pairingAndroid && (
              <AndroidPairing status={status} now={now} onStatus={setStatus} onClose={() => setPairingAndroid(false)} onNotMine={status.pending_approver ? () => void rejectWaiting() : startRemoving} />
            )}
            {approver && !replacing && !pairingAndroid && (ready || !native) && (
              <div className="space-y-3">
                {!samePhone && <p className="text-sm text-[#DAE3EE]">
                  {ready && (waitingWeb || lapsed) ? "Phone in use now: " : ""}
                  {approver.label || "Phone"}{native ? " (Android app)" : ""}
                  {!ready ? " is saved, but the test has not passed yet." : waitingWeb || lapsed ? "" : " is set up to approve requests."}
                </p>}
                {notificationsOff && <NotificationsOffNote available={status.available} />}
                {pushProblem && !waitingWeb && !samePhone && (
                  <p className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
                    {native
                      ? "The last notification did not reach this phone. Open the app on the phone to reconnect it."
                      : "The last notification did not reach this phone. Set it up again from the phone."}
                  </p>
                )}
                {ready && !notificationsOff && !waitingWeb && status.available && (
                  <label className="flex items-start gap-3 cursor-pointer">
                    <input type="checkbox" className="mt-0.5 shrink-0" checked={approver.lock_screen_detail === "minimal"} disabled={busy} onChange={(e) => void setDetail(e.target.checked)} />
                    <span className="text-sm text-[#DAE3EE]">
                      Hide details on the lock screen
                      <span className="block text-xs text-[#A3ACB6]">Notifications will only say “Approval needed”, without the service or device name.</span>
                    </span>
                  </label>
                )}
              </div>
            )}

            {waitingAndroid && !removing && (
              <ConfirmOnPhone
                phone={waitingAndroid}
                replaces={ready ? approver?.label || "Your current phone" : null}
                now={now}
                offline={offline}
                onNewCode={startAndroid}
                onNotMine={status.pending_approver ? () => void rejectWaiting() : startRemoving}
              />
            )}

            {needsSetupAgain && !replacing && !pairingAndroid && (
              <p role="alert" className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
                This phone cannot approve requests right now, because its last setup was not finished. Set it up again to use it.
              </p>
            )}

            {lapsed && !samePhone && !replacing && !pairingAndroid && !error && (
              <p role="alert" className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
                {lapsed === "here"
                  ? "This phone did not finish the test, so it cannot approve requests. Set it up again to use it."
                  : "The new phone did not finish the test, so it was not added. The phone you used before is still in place."}
              </p>
            )}

            {testing && !pairingAndroid && status.available && !testHere && (
              testHere === false ? (
                <div className="glass-well rounded-lg p-4 space-y-3">
                  <div role="status" className="space-y-1">
                    <p className="flex items-center gap-2 text-sm font-semibold text-[#DAE3EE]">
                      <Smartphone aria-hidden="true" className="h-4 w-4 shrink-0 text-[#FFB95F]" />
                      Almost done: run the test on the new phone
                    </p>
                    <p className="text-sm text-[#A3ACB6]">
                      On that phone, open NoOops the same way you set it up, go to Phone approval and tap “Run test”. It cannot approve anything until then.
                    </p>
                  </div>
                  {ready && <p className="text-sm text-[#A3ACB6]">The phone in use now stays in place until the test passes.</p>}
                  <TimeLeft until={waitingWeb?.expires_at ?? null} now={now} />
                  <OfflineNote show={offline} />
                </div>
              ) : prepareErr ? (
                <div role="alert" className="flex flex-wrap items-center gap-2 text-sm text-[#FFB4AB]">
                  <span>{prepareErr}</span>
                  <button type="button" onClick={() => setRetry((n) => n + 1)} className="ui-btn-secondary px-2.5 py-1 text-xs">Retry</button>
                </div>
              ) : (
                <p className="text-sm text-[#A3ACB6]">Loading…</p>
              )
            )}

            {showSteps && !supported && (
              <div className="glass-well rounded-lg p-4 space-y-2 text-sm text-[#DAE3EE]">
                {needsHomeScreen ? (
                  <>
                    <p className="font-semibold">First, add NoOops to your Home Screen</p>
                    <ol className="list-decimal pl-5 space-y-1 text-[#A3ACB6]">
                      <li>Tap the Share button in Safari.</li>
                      <li>Choose “Add to Home Screen”.</li>
                      <li>Open NoOops from the Home Screen, sign in, and come back to this section.</li>
                    </ol>
                    <p className="text-xs text-[#A3ACB6]">iPhone only delivers notifications to apps on the Home Screen (iOS 16.4 or later).</p>
                  </>
                ) : (
                  <p>This browser cannot receive notifications. Open {typeof window !== "undefined" ? window.location.host : "this server"} on the phone you want to approve from.</p>
                )}
              </div>
            )}

            {showSteps && supported && replacing && (resettingUp || samePhone) && (
              <p className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
                {samePhone
                  ? "This phone cannot approve requests until you finish all three steps."
                  : "This is the phone you use now. From step 2 it cannot approve requests until the test in step 3 passes, even if you cancel."}
              </p>
            )}
            {showSteps && supported && !deviceReady && (
              <p className="glass-well rounded-lg px-3 py-2 text-sm text-[#FFB95F]">
                This device has no Face ID, fingerprint or screen lock that passkeys can use. Set one up in the device settings, or use a different phone.
              </p>
            )}
            {showSteps && supported && (
              <ol className="space-y-3" data-prepared={prepared}>
                {(!approver || replacing) ? (
                  <>
                    <Step n={1} title="Turn on notifications" done={sub !== null}>
                      <p className="text-xs text-[#A3ACB6]">Do this on the phone you want to approve from. Your phone will ask for permission.</p>
                      {sub === null && (
                        <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
                          <button type="button" disabled={busy} onClick={() => void turnOnNotifications()} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
                            Turn on notifications
                          </button>
                        </div>
                      )}
                    </Step>
                    <Step n={2} title="Create a passkey" done={false}>
                      <p className="text-xs text-[#A3ACB6]">
                        Creates a passkey protected by your device biometrics or PIN so you can confirm requests from this phone. Enter your 6-digit code to continue.
                        {approver ? " This replaces the phone that is set up now." : ""}
                      </p>
                      {prepareErr && sub !== null && (
                        <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-[#FFB4AB]">
                          <span>{prepareErr}</span>
                          <button type="button" onClick={() => setRetry((n) => n + 1)} className="ui-btn-secondary px-2 py-1 text-xs">Retry</button>
                        </div>
                      )}
                      <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3">
                        <CodeField value={code} onChange={setCode} />
                        <button type="button" disabled={busy || sub === null || code.length !== 6 || !fresh(enrollOptions.current)} onClick={() => void savePhone()} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
                          Create passkey
                        </button>
                      </div>
                    </Step>
                  </>
                ) : (
                  <>
                    <Step n={1} title="Notifications enabled" done={true}>
                      <p className="text-xs text-[#A3ACB6]">Done on this device.</p>
                    </Step>
                    <Step n={2} title="Passkey saved" done={true}>
                      <p className="text-xs text-[#A3ACB6]">Done. Complete step 3 below to activate approvals.</p>
                    </Step>
                  </>
                )}
                <Step n={3} title="Run a test" done={false}>
                  <p className="text-xs text-[#A3ACB6]">Sends a test notification and asks for Face ID or fingerprint once. The phone cannot approve anything until this passes.</p>
                  {testing && ready && <p className="text-sm text-[#DAE3EE]">{samePhone ? "Finish the test to use this phone again." : "Passing the test makes this phone replace the one in use now."}</p>}
                  {testing && <TimeLeft until={waitingWeb?.expires_at ?? null} now={now} />}
                  {prepareErr && testing && (
                    <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-[#FFB4AB]">
                      <span>{prepareErr}</span>
                      <button type="button" onClick={() => setRetry((n) => n + 1)} className="ui-btn-secondary px-2 py-1 text-xs">Retry</button>
                    </div>
                  )}
                  <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
                    <button type="button" disabled={busy || !testing || !fresh(verifyChallenge.current)} onClick={() => void runTest()} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">
                      Run test
                    </button>
                  </div>
                </Step>
              </ol>
            )}

            {error && <p role="alert" className="text-xs text-[#FFB4AB]">{error}</p>}
            {note && <p role="status" className="text-xs text-[#4BE277]">{note}</p>}

            {!approver && !waitingAndroid && !pairingAndroid && (
              <div className="glass-well rounded-lg p-4 space-y-3">
                <p className="flex flex-wrap items-center gap-2 text-sm font-semibold text-[#DAE3EE]">Android app <ComingSoonBadge /></p>
                <p className="text-sm text-[#A3ACB6]">Approve requests from a NoOops app on your Android phone. It is not available to download yet. If you are testing it, you can pair it now.</p>
                <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
                  <button type="button" disabled={busy} onClick={startAndroid} className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50">Pair the Android app</button>
                </div>
              </div>
            )}

            {(approver || waitingAndroid) && !replacing && !pairingAndroid && (
              removing ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void removePhone();
                  }}
                  className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3"
                >
                  <span className="w-full sm:w-auto sm:mr-auto text-xs text-[#A3ACB6]">
                    {waitingPhone && ready
                      ? "This removes both the phone in use and the one waiting. Enter your 6-digit code."
                      : "Enter your 6-digit code to remove this phone."}
                  </span>
                  <CodeField value={code} onChange={setCode} />
                  <button type="button" onClick={() => { setRemoving(false); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
                  <button disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50">{waitingPhone && ready ? "Remove both" : "Remove phone"}</button>
                </form>
              ) : waitingAndroid ? null : (
                <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3">
                  {waitingWeb && ready ? (
                    <button type="button" disabled={busy} onClick={() => void rejectWaiting()} className="ui-btn-danger mr-auto px-3 py-1.5 text-xs disabled:opacity-50">{testHere ? "Cancel setup" : "Not my phone"}</button>
                  ) : (
                    <button type="button" disabled={busy} onClick={startRemoving} className="ui-btn-danger mr-auto px-3 py-1.5 text-xs disabled:opacity-50">Remove phone</button>
                  )}
                  {status.available && (
                    <button type="button" disabled={busy} onClick={startReplacing} className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50">
                      {native ? "Use the web app instead" : needsSetupAgain ? "Set up this phone again" : "Set up a different phone"}
                    </button>
                  )}
                  <button type="button" disabled={busy} onClick={startAndroid} className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50">
                    {native ? "Pair a different phone" : "Android app (coming soon)"}
                  </button>
                  {ready && !notificationsOff && !waitingWeb && status.available && (
                    <button type="button" disabled={busy} onClick={() => void sendTest()} className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50">Send test notification</button>
                  )}
                </div>
              )
            )}
            {replacing && (
              <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
                <button type="button" onClick={() => { setReplacing(false); setSub(null); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
              </div>
            )}
          </>
        )}
      </div>
    </details>
  );
}
