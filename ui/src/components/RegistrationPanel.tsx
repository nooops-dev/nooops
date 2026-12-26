// Settings: who can create an account. Invites on app.nooops.dev, an on/off switch on self-hosted servers.
import { Fragment, useState } from "react";
import { sanitizeSingleLineText } from "@nooops/shared";
import { api } from "../api.js";
import { CopyButton } from "./CopyButton.js";
import { CodeField } from "./TotpCodeField.js";
import { Link2, Mail } from "./icons.js";
import { Notice } from "./Notice.js";
import { Segmented } from "./SettingsLayout.js";

type InviteStatus = "waiting" | "signing_up" | "joined" | "expired" | "cancelled";
interface Invite { id: string; note: string; sent_to: string | null; sent_at: number | null; status: InviteStatus; created_at: number; expires_at: number; used_at: number | null; link: string | null }
interface Invites { limit: number | null; left: number | null; items: Invite[] }

export interface Registration {
  state: "open" | "closed" | "invite";
  server: { locked: boolean; codes_in_log: boolean } | null;
  invites: Invites | null;
}

const AMBER = "bg-[#FFB95F]/15 border-[#FFB95F]/35 text-[#FFDDB8]";
const NEUTRAL = "bg-[#222B33] border-[#5A626C] text-[#DAE3EE]";
const BADGE: Record<InviteStatus, [string, string]> = {
  waiting: ["Waiting", AMBER],
  signing_up: ["Signing up", AMBER],
  joined: ["Joined", "bg-[#4BE277]/10 border-[#4BE277]/35 text-[#4BE277]"],
  expired: ["Expired", NEUTRAL],
  cancelled: ["Cancelled", NEUTRAL],
};
const FILTERS: [string, string, InviteStatus[]][] = [
  ["all", "All", ["waiting", "signing_up", "joined", "expired", "cancelled"]],
  ["waiting", "Waiting", ["waiting", "signing_up"]],
  ["joined", "Joined", ["joined"]],
  ["ended", "Ended", ["expired", "cancelled"]],
];
// The table below looks like "Your devices" in App.tsx. Change them together.
// It needs more room than that one, so it turns into a table at xl, not lg.
const TH = "px-4 py-2.5 text-xs font-medium text-[#A3ACB6]";
const TD = "hidden xl:table-cell xl:px-4 xl:py-3.5 text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap";
const ACTION = "flex-1 xl:flex-none min-h-[40px] xl:min-h-0 xl:h-7 px-2.5 rounded-lg xl:rounded border border-[#29313A] text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50";
const PLAIN = `${ACTION} bg-[#222B33] hover:bg-[#313A43]`;
const STOP = `${ACTION} bg-[#182028] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6]`;
const message = (e: unknown) => (e instanceof Error ? e.message : "Something went wrong. Please try again.");

interface PanelProps { registration: Registration; onChange: (r: Registration) => void; formatDate: (ms: number) => string }

export function RegistrationPanel({ registration, onChange, formatDate }: PanelProps) {
  if (registration.invites) {
    return <InvitesPanel paused={registration.state !== "invite"} invites={registration.invites} formatDate={formatDate} onChange={(invites) => onChange({ ...registration, invites })} />;
  }
  return registration.server ? <ServerSwitch registration={registration} onChange={onChange} /> : null;
}

function InvitesPanel({ paused, invites, onChange, formatDate }: { paused: boolean; invites: Invites; onChange: (i: Invites) => void; formatDate: (ms: number) => string }) {
  const [way, setWay] = useState<"email" | "link">("email");
  const [email, setEmail] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  /** What just happened, shown inside the row it happened to. */
  const [news, setNews] = useState<{ id: string; text: string; ok: boolean } | null>(null);
  const [cancelling, setCancelling] = useState("");
  const [filter, setFilter] = useState("all");
  const [showAll, setShowAll] = useState(false);
  const none = invites.left === 0 || paused;

  async function run(what: string, action: () => Promise<void>, rowId?: string) {
    if (busy) return;
    setBusy(what);
    setError("");
    setNews(null);
    try {
      await action();
    } catch (e) {
      if (rowId) setNews({ id: rowId, text: message(e), ok: false });
      else setError(message(e));
    } finally {
      setBusy("");
    }
  }

  async function create(body: { email?: string; note?: string; replaces?: string }) {
    const res = await api<{ id: string; mail_error: string | null; invites: Invites }>("/api/invites", { method: "POST", body: JSON.stringify(body) });
    setFilter("all");
    setNews({ id: res.id, text: res.mail_error ?? (body.email ? "Invite sent." : "Link ready. Copy it and send it."), ok: !res.mail_error });
    onChange(res.invites);
  }

  async function change(id: string, method: string, path: string, done?: string) {
    const res = await api<{ invites: Invites }>(`/api/invites/${id}${path}`, { method, ...(method === "POST" ? { body: "{}" } : {}) });
    setCancelling("");
    if (done) setNews({ id, text: done, ok: true });
    onChange(res.invites);
  }

  const count = (statuses: InviteStatus[]) => invites.items.filter((i) => statuses.includes(i.status)).length;
  const filters = FILTERS.filter(([id, , statuses]) => id === "all" || count(statuses) > 0);
  const chosen = filters.find(([id]) => id === filter) ?? filters[0]!;
  const matching = invites.items.filter((i) => chosen[2].includes(i.status));
  const rows = showAll ? matching : matching.slice(0, 20);

  return (
    <>
      <section className="col-span-full glass-panel min-w-0 rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="new-invite-title">
        <div className="flex items-start justify-between gap-3 border-b border-[#29313A] pb-3">
          <div className="min-w-0">
            <h2 id="new-invite-title" className="font-headline text-xl text-[#DAE3EE]">New invite</h2>
            <p className="mt-1 text-xs text-[#A3ACB6]">Each one works for one person, for 14 days.</p>
          </div>
          <span className="shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 text-xs text-[#4BE277] tabular-nums">
            {invites.limit === null ? "No limit" : `${invites.left} of ${invites.limit} left`}
          </span>
        </div>
        <form
          className="flex max-w-3xl flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run("create", async () => {
              await create(way === "email" ? { email } : { note });
              setNote("");
              setEmail("");
            });
          }}
        >
          <Segmented label="How to invite" value={way} options={[["email", "Send an email"], ["link", "Get a link"]]} onChange={(next) => { setWay(next); setError(""); }} />
          {way === "email" ? (
            <input key="email" type="email" required autoComplete="off" aria-label="Their email address" aria-describedby="invite-help" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} disabled={none} placeholder="Their email address" className="ui-input min-h-10 min-w-0 flex-1 basis-56 px-3 py-2 text-sm disabled:opacity-50" />
          ) : (
            <input key="note" aria-label="Name this invite (optional)" aria-describedby="invite-help" value={note} onChange={(e) => setNote(e.target.value)} maxLength={60} disabled={none} placeholder="Who is it for? (optional)" className="ui-input min-h-10 min-w-0 flex-1 basis-56 px-3 py-2 text-sm disabled:opacity-50" />
          )}
          <button disabled={!!busy || none} className="ui-btn-primary min-h-10 w-full px-4 py-2 text-sm disabled:cursor-not-allowed disabled:opacity-45 sm:w-auto">{way === "link" ? "Create link" : busy === "create" ? "Sending…" : "Send invite"}</button>
          <p id="invite-help" className="w-full text-xs text-[#A3ACB6]">{way === "email" ? "They see your email address, and replies go to you." : "The name is only for you. You send the link yourself."}</p>
        </form>
        {paused && <Notice tone="error">Invites are switched off right now.</Notice>}
        {none && !paused && <p className="text-xs text-[#A3ACB6]">You have no invites left. Cancelling a waiting invite gives it back, and so does one that expires.</p>}
        {error && <Notice tone="error" role="alert">{error}</Notice>}
      </section>

      <section className="col-span-full glass-panel min-w-0 rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="invites-title">
        <div className="flex flex-col justify-between gap-3 border-b border-[#29313A] pb-4 sm:flex-row sm:items-center">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 id="invites-title" className="font-headline text-xl text-[#DAE3EE]">Your invites</h2>
              <span className="shrink-0 whitespace-nowrap font-mono text-xs px-2.5 py-0.5 rounded-full bg-[#222B33] text-[#DAE3EE] tabular-nums">{invites.items.length}</span>
            </div>
            <p className="text-xs text-[#A3ACB6]">Everyone you invited and what happened. Expired and cancelled ones leave after 30 days.</p>
          </div>
          {filters.length > 2 && (
            <div className="shrink-0 self-start sm:self-auto">
              <Segmented label="Show" value={chosen[0]} options={filters.map(([id, label, statuses]) => [id, `${label} ${count(statuses)}`] as const)} onChange={setFilter} />
            </div>
          )}
        </div>
        <div role="region" aria-label="Your invites" tabIndex={0} className="xl:glass-well xl:rounded-xl overflow-hidden xl:overflow-x-auto">
          {invites.items.length === 0 ? (
            <p className="text-sm text-[#A3ACB6] py-10 px-4 text-center">No invites yet. Send the first one with the box above.</p>
          ) : (
            <table aria-label="Your invites" className="block w-full xl:table text-left border-collapse">
              <thead className="hidden xl:table-header-group bg-[#182028] border-b border-[#29313A]">
                <tr>
                  <th className={TH}>Invite</th><th className={TH}>Sent</th><th className={TH}>Status</th><th className={TH}>Details</th><th className={`${TH} text-right`}>Actions</th>
                </tr>
              </thead>
              <tbody className="block space-y-3 xl:space-y-0 xl:table-row-group xl:divide-y xl:divide-[#29313A]">
                {rows.map((invite) => {
                  const [label, color] = BADGE[invite.status];
                  const live = invite.status === "waiting" || invite.status === "signing_up";
                  const ended = invite.status === "expired" || invite.status === "cancelled";
                  const name = sanitizeSingleLineText(invite.note || invite.sent_to || "") || "Link without a name";
                  const days = Math.max(1, Math.ceil((invite.expires_at * 1000 - Date.now()) / 86_400_000));
                  const details = live ? `${days} ${days === 1 ? "day" : "days"} left` : formatDate((invite.used_at ?? invite.expires_at) * 1000);
                  const sent = formatDate((invite.sent_at ?? invite.created_at) * 1000);
                  const how = invite.sent_to ? "Email" : "Link";
                  const Icon = invite.sent_to ? Mail : Link2;
                  const pill = `font-mono text-xs px-2 py-0.5 rounded-full border whitespace-nowrap ${color}`;
                  return (
                    <Fragment key={invite.id}>
                      <tr className={`block rounded-xl glass-well p-3.5 space-y-3 xl:rounded-none xl:border-0 xl:bg-transparent xl:p-0 xl:space-y-0 xl:table-row xl:hover:bg-[#222B33]/70 ${invite.status === "joined" ? "pb-0.5" : ""}`}>
                        <td className="block xl:table-cell xl:px-4 xl:py-3.5">
                          <div className="flex items-center justify-between gap-2.5">
                            <div className="flex min-w-0 items-center gap-2.5">
                              <div className="w-8 h-8 rounded-lg bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 text-[#4BE277]"><Icon aria-hidden="true" className="w-4 h-4" /></div>
                              <span className="text-sm font-semibold [overflow-wrap:anywhere]">{name}<span className="sr-only">, by {how.toLowerCase()}</span></span>
                            </div>
                            <span className={`xl:hidden shrink-0 ${pill}`}>{label}</span>
                          </div>
                        </td>
                        <td className="block xl:hidden">
                          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2.5 text-xs text-[#A3ACB6] tabular-nums">
                            <span>{how}: <span className="text-[#DAE3EE]">{sent}</span></span>
                            <span>{live ? "" : `${label}: `}<span className="text-[#DAE3EE]">{details}</span></span>
                          </div>
                        </td>
                        <td className={TD}>{sent}</td>
                        <td className={TD}><span className={pill}>{label}</span></td>
                        <td className={TD}>{details}</td>
                        <td className={`xl:table-cell xl:px-4 xl:py-3.5 ${invite.status === "joined" ? "hidden" : "block"}`}>
                          {cancelling === invite.id && live ? (
                            <div className="flex items-center justify-end gap-1.5" role="group" aria-label={`Confirm cancel ${name}`}>
                              <span className="text-xs text-[#FFB4AB]">{invite.status === "signing_up" ? "They are signing up. Sure?" : "Sure?"}</span>
                              <button type="button" disabled={!!busy} aria-label={`Confirm cancel ${name}`} onClick={() => void run("cancel", () => change(invite.id, "POST", "/cancel", "Cancelled. The link no longer works, and you have the invite back."), invite.id)} className="ui-btn-danger min-h-[40px] xl:min-h-0 xl:h-7 px-2.5 text-xs disabled:opacity-50">Yes</button>
                              <button type="button" onClick={() => setCancelling("")} className="ui-btn-secondary min-h-[40px] xl:min-h-0 xl:h-7 px-2.5 text-xs">No</button>
                            </div>
                          ) : (
                            <div className="flex items-center gap-2 xl:justify-end xl:gap-1.5">
                              {invite.status === "waiting" && invite.sent_to && invite.link && (
                                <button type="button" disabled={!!busy} aria-label={`Send again: ${name}`} onClick={() => void run("send", () => change(invite.id, "POST", "/send", "Sent again. It now works for another 14 days."), invite.id)} className={PLAIN}>Send again</button>
                              )}
                              {invite.link && <CopyButton text={invite.link} label="Copy link" copiedLabel="Copied" ariaLabel={`Copy link: ${name}`} className={PLAIN} />}
                              {live && <button type="button" aria-label={`Cancel: ${name}`} onClick={() => setCancelling(invite.id)} className={STOP}>Cancel</button>}
                              {ended && (
                                <>
                                  <button type="button" disabled={!!busy || none} aria-label={`Invite again: ${name}`} onClick={() => void run("again", () => create({ ...(invite.sent_to ? { email: invite.sent_to } : {}), note: invite.note, replaces: invite.id }), invite.id)} className={PLAIN}>Invite again</button>
                                  <button type="button" disabled={!!busy} aria-label={`Remove: ${name}`} onClick={() => void run("remove", () => change(invite.id, "DELETE", ""), invite.id)} className={STOP}>Remove</button>
                                </>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                      {news?.id === invite.id && (
                        <tr className="block xl:table-row xl:bg-[#111B23]"><td colSpan={5} className="block xl:table-cell px-1 xl:px-4 xl:py-3"><Notice tone={news.ok ? "ok" : "error"} role={news.ok ? "status" : "alert"}>{news.text}</Notice></td></tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
        {matching.length > rows.length && <div className="text-center"><button type="button" onClick={() => setShowAll(true)} className="ui-btn-secondary px-3 py-2 text-xs">Show all {matching.length}</button></div>}
      </section>
    </>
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
    <section className="col-span-full glass-panel rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="registration-title">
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
