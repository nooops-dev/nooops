// The admin page at /admin. The server decides who may use it; this screen only shows what it returns.
import { useCallback, useEffect, useState } from "react";
import { sanitizeSingleLineText } from "@nooops/shared";
import { api, ApiError, setCsrfToken } from "../api.js";
import { outcomeLabel } from "../auditLabels.js";
import { formatDateIntl, savedUnitSystem } from "../dates.js";
import { CopyButton } from "./CopyButton.js";
import { ChevronDown, Lock, Mail, ScrollText, User } from "./icons.js";
import { NoOopsLockup } from "./NoOopsLogo.js";
import { CodeField } from "./TotpCodeField.js";

type SignUp = "invite" | "open" | "closed";
interface Account {
  id: string; label: string; email: string; created_at: number; suspended_at: number | null; invite_limit: number | null;
  finished: boolean; site_admin: boolean; invited_by: string | null; joined: number; waiting: number;
}
interface Overview {
  registration: { state: SignUp; locked: boolean; default_invites: number };
  accounts: Account[];
  invites: { id: string; invited_by: string; created_at: number; expires_at: number; signing_up: boolean }[];
  log: { id: string; ts: number; outcome: string; actor: string; target: string | null }[];
}
type View = "loading" | "signed-out" | "not-admin" | "locked" | "open" | "failed";

const SIGN_UP: [SignUp, string, string][] = [
  ["invite", "Invite only", "People need an invite link."],
  ["open", "Open", "Anyone can create an account."],
  ["closed", "Closed", "Nobody can join, not even with an invite."],
];
const message = (e: unknown) => (e instanceof Error ? e.message : "Something went wrong. Please try again.");
const units = savedUnitSystem();
const day = (secs: number) => formatDateIntl(secs * 1000, units);
const clean = (email: string) => sanitizeSingleLineText(email);

const stateOf = (a: Account): State => (a.suspended_at !== null ? "suspended" : a.finished ? "member" : "signing-up");
type State = "member" | "signing-up" | "suspended";
type Tab = "accounts" | "joining" | "log";
const TABS: [Tab, string, typeof User][] = [["accounts", "Accounts", User], ["joining", "Sign-up", Mail], ["log", "Log", ScrollText]];
const FILTERS: ["all" | State, string][] = [["all", "All"], ["signing-up", "Signing up"], ["suspended", "Suspended"]];
const ROW = "md:grid md:grid-cols-[minmax(0,2.4fr)_6rem_minmax(0,1.6fr)_6.5rem_6rem_1.25rem] md:items-center md:gap-4";

function Badge({ children, tone }: { children: React.ReactNode; tone: string }) {
  return <span className={`shrink-0 whitespace-nowrap rounded-md bg-[#222B33] px-2 py-0.5 text-xs ${tone}`}>{children}</span>;
}

/** Only what stands out gets a badge; an ordinary member has none. */
function AccountBadge({ account }: { account: Account }) {
  if (account.site_admin) return <Badge tone="text-[#4BE277]">Admin</Badge>;
  const state = stateOf(account);
  if (state === "suspended") return <Badge tone="text-[#FFB4AB]">Suspended</Badge>;
  return state === "signing-up" ? <Badge tone="text-[#FFB95F]">Signing up</Badge> : null;
}

function Heading({ id, title, hint }: { id: string; title: string; hint: string }) {
  return (
    <div className="border-b border-[#29313A] pb-3">
      <h2 id={id} className="font-headline text-xl text-[#DAE3EE]">{title}</h2>
      <p className="mt-1 text-xs text-[#A3ACB6]">{hint}</p>
    </div>
  );
}

function Fact({ label, className = "", children }: { label: string; className?: string; children: React.ReactNode }) {
  return <div className={`min-w-0 ${className}`}><dt className="text-[#A3ACB6]">{label}</dt><dd className="mt-0.5 text-[#DAE3EE] tabular-nums [overflow-wrap:anywhere]">{children}</dd></div>;
}

export default function SiteAdminApp() {
  const [view, setView] = useState<View>("loading");
  const [data, setData] = useState<Overview | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  /** The one row being changed: "<what>:<id>". */
  const [editing, setEditing] = useState("");
  const [limit, setLimit] = useState("");
  const [tab, setTab] = useState<Tab>(() => TABS.find(([id]) => "#" + id === window.location.hash)?.[0] ?? "accounts");
  const [filter, setFilter] = useState<"all" | State>("all");
  const [openId, setOpenId] = useState("");
  const [done, setDone] = useState("");

  const load = useCallback(async () => {
    setData(await api<Overview>("/api/site-admin/overview", { cache: "no-store" }));
    setView("open");
  }, []);

  const fail = useCallback((e: unknown) => {
    if (e instanceof ApiError && e.status === 401) setView("signed-out");
    else if (e instanceof ApiError && e.status === 403) { setData(null); setView("locked"); }
    else {
      setError(message(e));
      setView((v) => (v === "loading" ? "failed" : v));
    }
  }, []);

  useEffect(() => {
    document.title = "Admin | NoOops";
    void (async () => {
      try {
        const status = await api<{ authenticated: boolean; csrfToken?: string; site_admin?: boolean }>("/api/auth/status", { cache: "no-store" });
        if (!status.authenticated) return setView("signed-out");
        if (!status.site_admin) return setView("not-admin");
        setCsrfToken(status.csrfToken ?? "");
        await load();
      } catch (e) {
        fail(e);
      }
    })();
  }, [load, fail]);

  useEffect(() => {
    if (!done) return;
    const timer = window.setTimeout(() => setDone(""), 5000);
    return () => window.clearTimeout(timer);
  }, [done]);

  async function run(path: string, method: string, body: unknown, message: string) {
    if (busy) return;
    setBusy(true);
    setError("");
    setDone("");
    try {
      await api(`/api/site-admin/${path}`, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      setEditing("");
      await load();
      setDone(message);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  async function unlock() {
    setBusy(true);
    setError("");
    try {
      await api("/api/site-admin/unlock", { method: "POST", body: JSON.stringify({ totp_code: code }) });
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && !/code/i.test(e.message)) setView("signed-out");
      else setError(message(e));
    } finally {
      setCode("");
      setBusy(false);
    }
  }

  function show(next: Tab) {
    setTab(next);
    setEditing("");
    setDone("");
    setError("");
    window.history.replaceState(null, "", "#" + next);
  }

  const signUp = SIGN_UP.find(([id]) => id === data?.registration.state);
  const query = search.trim().toLowerCase();
  const all = data?.accounts ?? [];
  const count = (id: "all" | State) => (id === "all" ? all.length : all.filter((a) => stateOf(a) === id).length);
  const filters = FILTERS.filter(([id]) => id === "all" || count(id) > 0);
  const chosen = filters.some(([id]) => id === filter) ? filter : "all";
  const accounts = all.filter((a) => (chosen === "all" || stateOf(a) === chosen)
    && (a.email.toLowerCase().includes(query) || (query !== "" && a.label.toLowerCase().replace("-", "").includes(query.replace(/[\s-]/g, "").replaceAll("o", "0")))));
  const oneAdmin = new Set(data?.log.map((l) => l.actor)).size < 2;

  const actions = (a: Account, email: string, allowed: number) => {
    if (a.site_admin) return <p className="text-xs text-[#A3ACB6]">Admin accounts are managed in the server's settings, not here.</p>;
    if (editing === "suspend:" + a.id) return (
      <div className="flex flex-wrap items-center justify-end gap-2">
        <span className="mr-auto text-xs text-[#FFB4AB]">They are signed out and their devices stop working. Their data is kept.</span>
        <button type="button" onClick={() => setEditing("")} className="ui-btn-secondary px-3 py-2 text-xs">Not now</button>
        <button type="button" disabled={busy} onClick={() => void run("accounts/" + a.id, "PATCH", { suspended: true }, `${email} is suspended.`)} className="ui-btn-danger px-3 py-2 text-xs">Suspend account</button>
      </div>
    );
    if (editing === "limit:" + a.id) return (
      <form onSubmit={(e) => { e.preventDefault(); void run("accounts/" + a.id, "PATCH", { invite_limit: Number(limit) }, `${email} now has ${limit} ${limit === "1" ? "invite" : "invites"} in total.`); }} className="flex flex-wrap items-center justify-end gap-2">
        <label className="mr-auto flex items-center gap-2 text-xs text-[#A3ACB6]">
          Invites in total
          <input autoFocus type="number" inputMode="numeric" min={0} max={1000} step={1} required value={limit} onChange={(e) => setLimit(e.target.value)} className="ui-input w-24 px-3 py-1.5 text-sm" />
        </label>
        <button type="button" onClick={() => setEditing("")} className="ui-btn-secondary px-3 py-2 text-xs">Not now</button>
        <button disabled={busy || limit === ""} className="ui-btn-primary px-3 py-2 text-xs disabled:opacity-50">Save</button>
      </form>
    );
    return (
      <div className="flex flex-wrap justify-end gap-2">
        <CopyButton text={a.label} label="Copy ID" copiedLabel="ID copied" ariaLabel={`Copy ID of ${email}`} className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs" />
        <button type="button" onClick={() => { setLimit(String(allowed)); setEditing("limit:" + a.id); }} className="ui-btn-secondary px-3 py-2 text-xs">Change invites</button>
        {a.suspended_at !== null
          ? <button type="button" disabled={busy} onClick={() => void run("accounts/" + a.id, "PATCH", { suspended: false }, `${email} can sign in again.`)} className="ui-btn-primary px-3 py-2 text-xs">Restore account</button>
          : <button type="button" onClick={() => setEditing("suspend:" + a.id)} className="ui-btn-secondary px-3 py-2 text-xs">Suspend</button>}
      </div>
    );
  };

  return (
    <div className="min-h-dvh bg-[#0B141C] text-[#DAE3EE]">
      <header className="sticky top-0 z-30 border-b border-[#29313A] bg-[#0B141C]">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-3">
          <NoOopsLockup className="h-5 w-auto" />
          <a href="/" className="inline-flex min-h-[36px] items-center px-2.5 py-1.5 text-xs text-[#A3ACB6] underline hover:text-[#DAE3EE]">Dashboard</a>
        </div>
      </header>
      <main className="mx-auto max-w-5xl space-y-4 p-4 sm:py-6">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <h1 className="font-headline text-2xl">Admin</h1>
          {view === "open" && signUp && (
            <button type="button" onClick={() => show("joining")} className="inline-flex min-h-9 items-center gap-2 rounded-lg px-2 text-xs text-[#A3ACB6] hover:bg-[#182028] hover:text-[#DAE3EE]">
              Sign-up <Badge tone={signUp[0] === "open" ? "text-[#FFB95F]" : "text-[#4BE277]"}>{signUp[1]}</Badge>
            </button>
          )}
        </div>

        {view === "loading" && <p role="status" className="text-sm text-[#A3ACB6]">Loading…</p>}
        {view === "signed-out" && (
          <section className="glass-panel mx-auto max-w-md rounded-xl p-4 sm:p-5 space-y-4">
            <p className="text-sm">Sign in first, then open this page again.</p>
            <a href="/login" className="ui-btn-primary flex justify-center px-4 py-2 text-sm">Sign in</a>
          </section>
        )}
        {view === "not-admin" && <section className="glass-panel mx-auto max-w-md rounded-xl p-4 sm:p-5"><p className="text-sm">This account is not an admin.</p></section>}
        {view === "failed" && <p role="alert" className="text-sm text-[#FFB4AB]">{error}</p>}
        {view === "locked" && (
          <form onSubmit={(e) => { e.preventDefault(); void unlock(); }} className="glass-panel mx-auto max-w-md rounded-xl p-4 sm:p-5 space-y-4 sm:mt-12">
            <div className="flex items-center gap-3">
              <Lock aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
              <h2 className="font-headline text-xl">Confirm it is you</h2>
            </div>
            <p className="text-sm text-[#A3ACB6]">Enter a new code from your authenticator app. This page then stays open for 15 minutes.</p>
            <div className="flex flex-wrap items-center gap-2">
              <CodeField value={code} onChange={setCode} />
              <button disabled={busy || code.length !== 6} className="ui-btn-primary px-4 py-2 text-sm disabled:opacity-50">Open admin page</button>
            </div>
            {error && <p role="alert" className="text-sm text-[#FFB4AB]">{error}</p>}
          </form>
        )}

        {view === "open" && data && (
          <>
            <nav aria-label="Admin sections" className="sticky top-[61px] z-20 -mx-4 bg-[#0B141C] px-4 pt-2 flex gap-1 border-b border-[#29313A] pb-2">
              {TABS.map(([id, label, Icon]) => (
                <button key={id} type="button" aria-current={tab === id ? "page" : undefined} onClick={() => show(id)} className={`inline-flex min-h-10 items-center gap-2 rounded-md border px-3 text-xs font-medium ${tab === id ? "border-[#29313A] bg-[#222B33] text-[#DAE3EE]" : "border-transparent text-[#A3ACB6] hover:bg-[#182028] hover:text-[#DAE3EE]"}`}>
                  <Icon aria-hidden="true" className={`h-4 w-4 shrink-0 ${tab === id ? "text-[#4BE277]" : ""}`} />{label}
                </button>
              ))}
            </nav>
            {error && <p role="alert" className="text-sm text-[#FFB4AB] [overflow-wrap:anywhere]">{error}</p>}
            <div role="status" className="pointer-events-none fixed inset-x-4 bottom-4 z-40 mx-auto max-w-md">
              {done && <p className="pointer-events-auto rounded-lg border border-[#4BE277]/40 bg-[#111B23] px-4 py-3 text-center text-sm text-[#4BE277] shadow-[0_12px_32px_rgba(0,0,0,0.4)] [overflow-wrap:anywhere]">{done}</p>}
            </div>

            {tab === "accounts" && (
              <section aria-label="Accounts" className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <input type="search" aria-label="Find an account" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Find by email or account ID" className="ui-input min-w-0 flex-1 basis-60 px-3 py-2 text-sm" />
                  {filters.length > 1 && (
                    <div role="group" aria-label="Show" className="glass-well inline-flex gap-1 rounded-lg p-1 text-xs">
                      {filters.map(([id, label]) => (
                        <button key={id} type="button" aria-pressed={chosen === id} onClick={() => setFilter(id)} className={`min-h-8 whitespace-nowrap rounded-md px-2.5 font-medium ${chosen === id ? "bg-[#222B33] text-[#DAE3EE]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}>
                          {label} <span className="tabular-nums">{count(id)}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                {accounts.length === 0 ? <p className="py-6 text-center text-sm text-[#A3ACB6]">No account matches that.</p> : (
                  <div className="glass-surface overflow-hidden rounded-xl">
                    <div aria-hidden="true" className={`hidden border-b border-[#29313A] bg-[#182028] px-4 py-2.5 text-xs text-[#A3ACB6] ${ROW}`}>
                      <span>Account</span><span>Joined</span><span>Invited by</span><span>Invites used</span><span /><span />
                    </div>
                    <ul className="divide-y divide-[#29313A]">
                      {accounts.map((a) => {
                        const email = clean(a.email), allowed = a.invite_limit ?? data.registration.default_invites, open = openId === a.id;
                        const used = a.site_admin ? String(a.joined + a.waiting) : `${a.joined + a.waiting} of ${allowed}`;
                        return (
                          <li key={a.id}>
                            <button type="button" aria-expanded={open} onClick={() => { setOpenId(open ? "" : a.id); setEditing(""); }} className={`flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs text-[#A3ACB6] hover:bg-[#182028] focus-visible:-outline-offset-2 ${open ? "bg-[#182028]" : ""} ${ROW}`}>
                              <span className="min-w-0">
                                <span className="block truncate text-sm font-medium text-[#DAE3EE]">{email}</span>
                                <span className="mt-0.5 block font-mono">{a.label}</span>
                              </span>
                              <span className="hidden tabular-nums md:block">{day(a.created_at)}</span>
                              <span className="hidden truncate md:block">{a.invited_by ? clean(a.invited_by) : "No invite"}</span>
                              <span className="hidden tabular-nums md:block">{used}</span>
                              <span className="ml-auto md:ml-0"><AccountBadge account={a} /></span>
                              <ChevronDown aria-hidden="true" className={`h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`} />
                            </button>
                            {open && (
                              <div className="space-y-4 border-t border-[#29313A] bg-[#111B23] p-4 md:flex md:items-center md:gap-6 md:space-y-0">
                                <dl className="grid shrink-0 grid-cols-2 gap-x-4 gap-y-3 text-xs md:block">
                                  <Fact className="md:hidden" label={a.finished ? "Joined" : "Started signing up"}>{day(a.created_at)}</Fact>
                                  <Fact className="md:hidden" label="Invited by">{a.invited_by ? clean(a.invited_by) : "No invite"}</Fact>
                                  <Fact className="col-span-2" label="Their invites">{a.joined} joined, {a.waiting} waiting, {a.site_admin ? "no limit" : `${Math.max(0, allowed - a.joined - a.waiting)} left`}</Fact>
                                </dl>
                                <div className="min-w-0 flex-1 border-t border-[#29313A] pt-3 md:border-0 md:pt-0">{actions(a, email, allowed)}</div>
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
              </section>
            )}

            {tab === "joining" && (
              <div className="space-y-4">
                <section className="glass-panel rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="sign-up">
                  <Heading id="sign-up" title="Who can sign up" hint="Changes work at once. Existing accounts are not affected." />
                  <fieldset disabled={busy || data.registration.locked} className="grid gap-2 sm:grid-cols-3">
                    <legend className="sr-only">Who can sign up</legend>
                    {SIGN_UP.map(([value, label, hint]) => {
                      const active = data.registration.state === value;
                      return (
                        <label key={value} className={`flex cursor-pointer items-start gap-3 rounded-lg border p-3 ${active ? "border-[#4BE277]/60 bg-[#222B33]" : "border-[#29313A] bg-[#0B141C] hover:bg-[#141C24]"}`}>
                          <input type="radio" name="sign-up" checked={active} onChange={() => (value === "open" ? setEditing("open:") : void run("registration", "PUT", { state: value }, value === "closed" ? "Sign-up is closed." : "Sign-up is invite only."))} className="mt-0.5 h-4 w-4 shrink-0 accent-[#4BE277]" />
                          <span className="text-xs leading-relaxed text-[#A3ACB6]"><span className="block text-sm font-semibold text-[#DAE3EE]">{label}</span>{hint}</span>
                        </label>
                      );
                    })}
                  </fieldset>
                  {editing === "open:" && (
                    <div className="flex flex-wrap items-center justify-end gap-2">
                      <span className="mr-auto text-xs text-[#FFB95F]">Anyone on the internet could sign up. Open it?</span>
                      <button type="button" onClick={() => setEditing("")} className="ui-btn-secondary px-3 py-2 text-xs">Not now</button>
                      <button type="button" disabled={busy} onClick={() => void run("registration", "PUT", { state: "open" }, "Sign-up is open to everyone.")} className="ui-btn-primary px-3 py-2 text-xs">Open sign-up</button>
                    </div>
                  )}
                  {data.registration.locked && <p className="text-xs text-[#FFB95F]">The server's settings keep sign-up closed.</p>}
                </section>

                <section className="glass-panel rounded-xl p-4 sm:p-5" aria-labelledby="open-invites">
                  <Heading id="open-invites" title="Unused invites" hint="Links that still work. Cancelling one gives it back to the person who made it." />
                  {data.invites.length === 0 ? <p className="pt-4 text-sm text-[#A3ACB6]">No unused invites right now.</p> : (
                    <ul className="divide-y divide-[#29313A]">
                      {data.invites.map((i) => (
                        <li key={i.id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3 last:pb-0">
                          <div className="min-w-0 flex-1 basis-32">
                            <p className="truncate text-sm font-medium">{clean(i.invited_by)}</p>
                            <p className="mt-0.5 text-xs text-[#A3ACB6] tabular-nums">{i.signing_up ? "Someone is signing up with it" : `Works until ${day(i.expires_at)}`}</p>
                          </div>
                          {editing === "invite:" + i.id ? (
                            <div className="flex gap-2">
                              <button type="button" onClick={() => setEditing("")} className="ui-btn-secondary px-3 py-2 text-xs">Keep it</button>
                              <button type="button" disabled={busy} onClick={() => void run("invites/" + i.id, "DELETE", undefined, "Invite cancelled.")} className="ui-btn-danger px-3 py-2 text-xs">Cancel invite</button>
                            </div>
                          ) : <button type="button" aria-label={`Cancel invite from ${clean(i.invited_by)}`} onClick={() => setEditing("invite:" + i.id)} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>}
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>
            )}

            {tab === "log" && (
              <section className="glass-panel rounded-xl p-4 sm:p-5" aria-labelledby="admin-log">
                <Heading id="admin-log" title="Admin log" hint="The last 50 things admins did on this page." />
                <ul>
                  {data.log.map((l, i) => {
                    const date = formatDateIntl(l.ts, units), first = i === 0 || date !== formatDateIntl(data.log[i - 1]!.ts, units);
                    return (
                      <li key={l.id} className="text-xs">
                        {first && <p className="pb-1 pt-4 font-semibold tabular-nums">{date}</p>}
                        <div className="flex gap-4 py-1.5">
                          <span className="shrink-0 font-mono text-[#A3ACB6] tabular-nums">{new Date(l.ts).toTimeString().slice(0, 8)}</span>
                          <span className="min-w-0 [overflow-wrap:anywhere]">{outcomeLabel(l.outcome)}{l.target && <span className="text-[#A3ACB6]"> {clean(l.target)}</span>}{!oneAdmin && <span className="text-[#A3ACB6]"> by {clean(l.actor)}</span>}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}
