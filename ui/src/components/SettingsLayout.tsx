// The logic map of the dashboard, and the shared pieces of its pages.
//
//   Vault     What keys do I have?
//   Access    Who and what can use them?   (devices, servers, approvals, history)
//   Settings  Me, and how NoOops is set up (signing in, preferences, imports, backups)
//
// Where does a new control go? If it changes what a device, server or agent can do with
// a key, it goes in Access. If it is about the person or the app, it goes in Settings.
// Each question has one home: never split it over two tabs.
import type { ReactNode } from "react";
import { AlertTriangle, Download, FolderGit2, Laptop, Mail, Plug, ScrollText, Shield, SlidersHorizontal, User } from "./icons.js";
import { Dropdown } from "./Dropdown.js";

export type AccessSection = "devices" | "approvals" | "rules" | "audit";
export type SettingsSection = "personal" | "preferences" | "accounts" | "services" | "github" | "backups" | "danger";

interface Page<Id extends string> { id: Id; label: string; about: string; Icon: typeof User; count?: number }
interface PageGroup<Id extends string> { title: string; items: Page<Id>[] }

/** The one list of Access pages. The menu, the phone picker and the page titles all use it. */
export function accessGroups(waiting: number): PageGroup<AccessSection>[] {
  return [
    { title: "Who can use my keys?", items: [{ id: "devices", label: "Devices and servers", about: "Computers and servers that can use your keys. Connect one, change what it may do, or remove it.", Icon: Laptop }] },
    {
      title: "When does it ask me?",
      items: [
        { id: "approvals", label: "Approvals", about: "Risky requests wait here until you say yes or no.", Icon: Shield, count: waiting },
        { id: "rules", label: "Approval rules", about: "Choose which requests must wait for you, and approve them from your phone.", Icon: SlidersHorizontal },
      ],
    },
    { title: "What happened?", items: [{ id: "audit", label: "Activity", about: "What used your keys, and what changed in your account.", Icon: ScrollText }] },
  ];
}

/** The one list of Settings pages. */
export function settingsGroups(signup: "invites" | "server" | null): PageGroup<SettingsSection>[] {
  return [
    {
      title: "About me",
      items: [
        { id: "personal", label: "Account and sign-in", about: "Your email, password, passkeys and authenticator, and your way back in.", Icon: User },
        { id: "preferences", label: "Preferences", about: "How NoOops looks in this browser.", Icon: SlidersHorizontal },
        ...(signup === "invites" ? [{ id: "accounts", label: "Invites", about: "Invite someone by email, or with a link you share yourself.", Icon: Mail } as const] : []),
        ...(signup === "server" ? [{ id: "accounts", label: "New accounts", about: "Choose whether other people can sign up on this server.", Icon: Mail } as const] : []),
      ],
    },
    {
      title: "About my vault",
      items: [
        { id: "services", label: "Custom services", about: "APIs you added yourself, for keys that are not in the built-in list.", Icon: Plug },
        { id: "github", label: "GitHub", about: "Bring your organizations and repositories in as folders for your keys.", Icon: FolderGit2 },
        { id: "backups", label: "Backups", about: "Save an encrypted copy of your vault, or restore one.", Icon: Download },
        { id: "danger", label: "Delete data", about: "Permanently delete your secrets or your whole account.", Icon: AlertTriangle },
      ],
    },
  ];
}

interface NavProps<Id extends string> { name: "Access" | "Settings"; groups: PageGroup<Id>[]; current: Id; onSelect: (id: Id) => void }

/** Grouped side menu (lg and up). */
export function PageMenu<Id extends string>({ name, groups, current, onSelect }: NavProps<Id>) {
  return (
    <nav aria-label={`${name} pages`} className="space-y-5">
      {groups.map((group) => (
        <div key={group.title} role="group" aria-label={group.title} className="space-y-1">
          <div aria-hidden="true" className="px-2.5 pb-1 text-xs text-[#A3ACB6]">{group.title}</div>
          {group.items.map(({ id, label, Icon, count }) => {
            const active = current === id;
            return (
              <button
                key={id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSelect(id)}
                className={`flex w-full items-center gap-2 rounded-md border px-2.5 py-2 text-left text-sm transition ${
                  active
                    ? "border-[#29313A] bg-[#222B33] font-medium text-[#DAE3EE]"
                    : "border-transparent text-[#A3ACB6] hover:bg-[#141C24] hover:text-[#DAE3EE]"
                }`}
              >
                <Icon aria-hidden="true" className={`h-4 w-4 shrink-0 ${active ? "text-[#4BE277]" : ""}`} />
                <span className="truncate">{label}</span>
                {count ? <span className="ml-auto shrink-0 rounded-md bg-[#0B141C] px-2 py-0.5 text-xs tabular-nums text-[#FFB95F]">{count}<span className="sr-only"> waiting</span></span> : null}
              </button>
            );
          })}
        </div>
      ))}
    </nav>
  );
}

/** One full-width picker (below lg), so no page hides off the edge of the screen. */
export function PagePicker<Id extends string>({ name, groups, current, onSelect }: NavProps<Id>) {
  return (
    <div className="lg:hidden fixed top-[53px] inset-x-0 z-20 border-b border-[#29313A] bg-[#0B141C]/95 px-3.5 py-2 backdrop-blur-xl md:static md:mt-4 md:max-w-sm md:border-0 md:bg-transparent md:px-0 md:backdrop-blur-none">
      <Dropdown
        label={`${name} page`}
        value={current}
        groups={groups.map(({ title, items }) => ({ title, options: items.map(({ id, label, Icon, count }) => ({ value: id, label, Icon, waiting: count })) }))}
        onChange={onSelect}
        className="w-full py-2 px-3 text-base font-medium"
      />
    </div>
  );
}

/**
 * Settings cards in two columns when there is room, otherwise one. Cards next to each other are always
 * the same height. A card that needs the whole width takes `col-span-full`.
 */
export function SettingsColumns({ children }: { children: ReactNode }) {
  return (
    <div className="@container">
      <div className="grid grid-cols-1 gap-6 @4xl:grid-cols-2">{children}</div>
    </div>
  );
}

export function SettingsCard({ id, title, about, badge, children }: { id: string; title: string; about?: ReactNode; badge?: ReactNode; children: ReactNode }) {
  return (
    <section className="glass-panel min-w-0 rounded-xl p-4 sm:p-5" aria-labelledby={id}>
      <div className="flex items-start justify-between gap-3 border-b border-[#29313A] pb-3">
        <div className="min-w-0">
          <h2 id={id} className="font-headline text-xl text-[#DAE3EE]">{title}</h2>
          {about && <p className="mt-1 max-w-[44rem] text-xs text-[#A3ACB6]">{about}</p>}
        </div>
        {badge}
      </div>
      <div className="divide-y divide-[#29313A] [&>*:last-child]:pb-0">{children}</div>
    </section>
  );
}

/** Name and current value on the left, one control on the right, and an optional form below. */
export function SettingRow({ title, value, about, action, children }: { title: string; value?: ReactNode; about?: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return (
    <div className="space-y-3 py-4">
      <div className="flex items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-[#DAE3EE]">{title}</div>
          {value && <div className="mt-0.5 text-sm text-[#DAE3EE] [overflow-wrap:anywhere]">{value}</div>}
          {about && <div className="mt-0.5 max-w-[44rem] text-xs leading-relaxed text-[#A3ACB6]">{about}</div>}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </div>
      {children}
    </div>
  );
}

export function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: readonly (readonly [T, string])[]; onChange: (next: T) => void }) {
  return (
    <div className="glass-well inline-flex items-center gap-1 rounded-lg p-1 text-xs" role="group" aria-label={label}>
      {options.map(([id, text]) => (
        <button
          key={id}
          type="button"
          aria-pressed={value === id}
          onClick={() => onChange(id)}
          className={`min-h-8 rounded-md px-3 font-medium transition ${value === id ? "bg-[#222B33] text-[#DAE3EE]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

/** Page title from the map (md and up; phones show the picker, then the same one-line explanation). */
export function PageTitle<Id extends string>({ groups, current }: { groups: PageGroup<Id>[]; current: Id }) {
  const page = groups.flatMap((group) => group.items).find((item) => item.id === current);
  return (
    <div className="hidden md:block">
      <h1 className="font-headline text-2xl text-[#DAE3EE]">{page?.label}</h1>
      <p className="mt-1 text-sm text-[#A3ACB6]">{page?.about}</p>
    </div>
  );
}
