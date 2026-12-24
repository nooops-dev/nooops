// Settings: who can create an account. Invites on app.nooops.dev, an on/off switch on self-hosted servers.
import { useState } from "react";
import { sanitizeSingleLineText } from "@nooops/shared";
import { api } from "../api.js";
import { CopyButton } from "./CopyButton.js";
import { CodeField } from "./TotpCodeField.js";
import { Mail } from "./icons.js";

type InviteStatus = "waiting" | "signing_up" | "joined" | "expired";
interface Invite { id: string; note: string; status: InviteStatus; created_at: number; expires_at: number; used_at: number | null; link: string | null }
interface Invites { limit: number | null; left: number | null; items: Invite[] }

export interface Registration {
  state: "open" | "closed" | "invite";
  server: { locked: boolean; codes_in_log: boolean } | null;
  invites: Invites | null;
}

const BADGE: Record<InviteStatus, [string, string]> = {
  waiting: ["Waiting", "text-[#FFB95F]"],
  signing_up: ["Signing up", "text-[#FFB95F]"],
  joined: ["Joined", "text-[#4BE277]"],
  expired: ["Expired", "text-[#A3ACB6]"],
};
const message = (e: unknown) => (e instanceof Error ? e.message : "Something went wrong. Please try again.");

interface PanelProps { registration: Registration; onChange: (r: Registration) => void; formatDate: (ms: number) => string }

export function RegistrationPanel({ registration, onChange, formatDate }: PanelProps) {
  if (registration.invites) {
    return <InvitesPanel paused={registration.state !== "invite"} invites={registration.invites} formatDate={formatDate} onChange={(invites) => onChange({ ...registration, invites })} />;
  }
  return registration.server ? <ServerSwitch registration={registration} onChange={onChange} /> : null;
}

function InvitesPanel({ paused, invites, onChange, formatDate }: { paused: boolean; invites: Invites; onChange: (i: Invites) => void; formatDate: (ms: number) => string }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fresh, setFresh] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState<string | null>(null);
  const none = invites.left === 0 || paused;

  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="glass-panel rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="invites-title">
      <div className="flex items-start justify-between gap-3 border-b border-[#29313A] pb-3">
        <div className="min-w-0">
          <h2 id="invites-title" className="font-headline text-xl text-[#DAE3EE]">Your invites</h2>
          <p className="mt-1 text-xs text-[#A3ACB6]">Each link works for one person, for 14 days.</p>
        </div>
        <span className="shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 text-xs text-[#4BE277] tabular-nums">
          {invites.limit === null ? "No limit" : `${invites.left} of ${invites.limit} left`}
        </span>
      </div>

      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void run(async () => {
            const res = await api<{ id: string; invites: Invites }>("/api/invites", { method: "POST", body: JSON.stringify({ note }) });
            setNote("");
            setFresh(res.id);
            onChange(res.invites);
          });
        }}
      >
        <label className="block min-w-0 flex-1 basis-56 text-xs text-[#A3ACB6]">
          Name this invite (optional)
          <input aria-describedby="invite-name-help" value={note} onChange={(e) => setNote(e.target.value)} maxLength={60} disabled={none} placeholder="For example: Dana" className="ui-input mt-1 w-full px-3 py-2 text-sm disabled:opacity-50" />
        </label>
        <button disabled={busy || none} className="ui-btn-primary order-3 sm:order-2 min-h-10 w-full sm:w-auto px-4 py-2 text-sm disabled:opacity-45 disabled:cursor-not-allowed">Create invite</button>
        <p id="invite-name-help" className="order-2 sm:order-3 w-full text-xs text-[#A3ACB6]">Any name that helps you remember who gets it. Only you see it, and we do not contact them.</p>
      </form>
      {paused && <p className="text-xs text-[#FFB95F]">Invites are switched off right now.</p>}
      {none && !paused && <p className="text-xs text-[#A3ACB6]">You have no invites left. Cancelling a waiting invite gives it back, and so does one that expires.</p>}
      {error && <p role="alert" className="text-sm text-[#FFB4AB]">{error}</p>}

      {invites.items.length === 0 ? (
        <div className="glass-well rounded-xl p-4 space-y-2">
          <div className="flex items-center gap-3">
            <Mail aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
            <p className="text-sm font-semibold text-[#DAE3EE]">No invites yet</p>
          </div>
          <p className="text-xs text-[#A3ACB6]">Create one, then send the link to the person yourself.</p>
        </div>
      ) : (
        <ul className="space-y-3" aria-label="Your invites">
          {invites.items.map((invite) => {
            const [label, color] = BADGE[invite.status];
            const open = invite.status === "waiting" || invite.status === "signing_up";
            const name = sanitizeSingleLineText(invite.note) || "Invite without a name";
            return (
              <li key={invite.id} className="glass-well rounded-xl p-3.5 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-[#DAE3EE] [overflow-wrap:anywhere]">{name}</p>
                    <p className="mt-0.5 text-xs text-[#A3ACB6] tabular-nums">
                      {invite.used_at !== null ? `Joined ${formatDate(invite.used_at * 1000)}` : `${open ? "Works until" : "Expired"} ${formatDate(invite.expires_at * 1000)}`}
                    </p>
                  </div>
                  <span className={`shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 text-xs ${color}`}>{label}</span>
                </div>
                {fresh === invite.id && invite.link && (
                  <p role="status" className="text-xs text-[#4BE277]">Invite ready. Copy the link and send it.</p>
                )}
                {invite.link && <p className="rounded-lg bg-[#060F16] px-3 py-2 font-mono text-xs text-[#DAE3EE] break-all select-all">{invite.link}</p>}
                {open && (
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    {cancelling === invite.id ? (
                      <>
                        <span className="mr-auto text-xs text-[#FFB4AB]">{invite.status === "signing_up" ? "Someone is signing up with it. Cancel anyway?" : "The link stops working. Cancel it?"}</span>
                        <button type="button" onClick={() => setCancelling(null)} className="ui-btn-secondary px-3 py-1.5 text-xs">Keep it</button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void run(async () => {
                            const res = await api<{ invites: Invites }>(`/api/invites/${invite.id}`, { method: "DELETE" });
                            setCancelling(null);
                            onChange(res.invites);
                          })}
                          className="ui-btn-danger px-3 py-1.5 text-xs"
                        >
                          Cancel invite
                        </button>
                      </>
                    ) : (
                      <>
                        <button type="button" aria-label={`Cancel invite: ${name}`} onClick={() => setCancelling(invite.id)} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
                        {invite.link && <CopyButton text={invite.link} label="Copy link" copiedLabel="Link copied" ariaLabel={`Copy link: ${name}`} className="ui-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs" />}
                      </>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function ServerSwitch({ registration, onChange }: { registration: Registration; onChange: (r: Registration) => void }) {
  const { locked, codes_in_log } = registration.server!;
  const open = registration.state === "open";
  const [asking, setAsking] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function save(next: boolean) {
    setBusy(true);
    setError("");
    try {
      await api("/api/registration", { method: "PUT", body: JSON.stringify({ open: next, ...(next ? { totp_code: code } : {}) }) });
      setAsking(false);
      onChange({ ...registration, state: next ? "open" : "closed" });
    } catch (e) {
      setError(message(e));
    } finally {
      setCode("");
      setBusy(false);
    }
  }

  return (
    <section className="glass-panel rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="registration-title">
      <div className="flex items-start justify-between gap-3 border-b border-[#29313A] pb-3">
        <div className="min-w-0">
          <h2 id="registration-title" className="font-headline text-xl text-[#DAE3EE]">Sign-up</h2>
        </div>
        <span className={`shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 text-xs ${open ? "text-[#FFB95F]" : "text-[#4BE277]"}`}>{open ? "Open" : "Closed"}</span>
      </div>
      <label className={`flex items-start gap-3 ${locked ? "" : "cursor-pointer"}`}>
        <input
          type="checkbox"
          checked={open}
          disabled={locked || busy}
          onChange={(e) => {
            setError("");
            if (e.target.checked) setAsking(true);
            else void save(false);
          }}
          className="mt-0.5 rounded-sm bg-[#060F16] border-[#5A626C]"
        />
        <span className="text-xs leading-relaxed text-[#A3ACB6]">
          <span className="block font-semibold text-[#DAE3EE]">Allow new accounts</span>
          Anyone who can open this server can sign up. Each account gets its own vault and cannot see yours.
        </span>
      </label>
      {locked && <p className="text-xs text-[#FFB95F]">The server is set to <code className="font-mono">REGISTRATION_MODE=closed</code>. Change that to <code className="font-mono">single</code> to use this switch.</p>}
      {open && codes_in_log && <p className="text-xs text-[#A3ACB6]">Email is not set up, so sign-up codes appear in the server log. Pass the code on to the person signing up.</p>}
      {asking && !open && (
        <form onSubmit={(e) => { e.preventDefault(); void save(true); }} className="glass-well rounded-lg p-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-[#FFB95F]">Enter a 6-digit code to allow new accounts:</span>
          <CodeField value={code} onChange={setCode} />
          <button type="button" onClick={() => { setAsking(false); setCode(""); setError(""); }} className="ui-btn-secondary px-3 py-1.5 text-xs">Cancel</button>
          <button disabled={busy || code.length !== 6} className="ui-btn-primary px-3 py-1.5 text-xs disabled:opacity-50">Confirm</button>
        </form>
      )}
      {error && <p role="alert" className="text-sm text-[#FFB4AB]">{error}</p>}
    </section>
  );
}
