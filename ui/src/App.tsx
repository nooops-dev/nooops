import { reviewServiceDestination } from "./serviceDestination.js";
import { outcomeLabel } from "./auditLabels.js";
import { Dropdown } from "./components/Dropdown.js";
import type { DropdownGroup, DropdownOption } from "./components/Dropdown.js";
import { Notice } from "./components/Notice.js";
import { InferenceBudget } from "./components/InferenceBudget.js";
import { ApprovalsPanel } from "./components/ApprovalsPanel.js";
import { SshHostsPanel } from "./components/SshHostsPanel.js";
import { GitHubScopePicker } from "./components/GitHubScopePicker.js";
import { WorkspaceGuidePanel } from "./components/WorkspaceGuidePanel.js";
import { CopyButton, clearCopiedClipboard } from "./components/CopyButton.js";
import { generateBackupPassphrase, type BackupPassphraseMode } from "./data/backupPassphrase.js";
import { ItemForm, ItemRow, placeKey, type ItemKind, type VaultItem } from "./components/VaultItems.js";
import { SigningKeyForm, SigningKeyRow, type SigningKeyItem } from "./components/SigningKeys.js";
import { CodePrompt } from "./components/TotpCodeField.js";
import { ServiceBrandIcon } from "./components/ServiceBrandIcon.js";
import { DeviceOsIcon } from "./components/DeviceOsIcon.js";
import serviceBrands from "./data/serviceBrands.json";
import { exampleAddress, homelabServices, replacedBrandIds } from "./data/homelabServices.js";
import { Fragment, useEffect, useLayoutEffect, useRef, useMemo, useState } from "react";
import {
  isReadOnly,
  evaluatePassword,
  sanitizeDisplayText,
  sanitizeSingleLineText,
  validateBackupPassphrase,
  type DevicePolicyPreset,
  type SshHost,
} from "@nooops/shared";
import { PasswordStrength } from "./components/PasswordStrength.js";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bell,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  Folder,
  FolderGit2,
  GitRepo,
  FolderOpen,
  HelpCircle,
  KeyRound,
  Laptop,
  LogOut,
  Mail,
  Menu,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Upload,
  User,
  X,
  Zap,
  Lock,
} from "./components/icons.js";
import type { ServiceDef } from "@nooops/shared";
import { api, ApiError, setCsrfToken } from "./api.js";
import { NoOopsLockup, NoOopsWordmark, OopsMascot } from "./components/NoOopsLogo.js";
import { InteractiveBackground } from "./components/InteractiveBackground.js";
import { QrCode } from "./components/QrCode.js";
import { LoginPasskeys } from "./components/LoginPasskeys.js";
import { askForLoginPasskey, loginPasskeyError, loginPasskeySupported } from "./passkey.js";
import { RegistrationPanel, type Registration } from "./components/RegistrationPanel.js";
import { accessGroups, PageMenu, PagePicker, PageTitle, Segmented, SettingRow, SettingsCard, SettingsColumns, settingsGroups, type AccessSection, type SettingsSection } from "./components/SettingsLayout.js";
import { formatDateIntl, savedUnitSystem, type UnitSystem } from "./dates.js";

interface AuthStatus {
  authenticated: boolean;
  username?: string;
  csrfToken?: string;
  /** Only says whether to show the link; the server checks every admin request itself. */
  site_admin?: boolean;
  account_id?: string;
}

interface Org {
  id: string;
  slug: string;
  display_name: string;
  is_personal: number;
  /** The account that holds the person's own folders. */
  is_folders?: number;
}
interface Repo {
  id: string;
  org_id: string;
  name: string;
  github_missing_at?: number | null;
  /** Made by hand, not found on GitHub. */
  is_manual?: number;
}
interface NotificationItem {
  id: string;
  kind: string;
  severity: "info" | "warn" | "critical";
  title: string;
  body: string;
  repo_id: string | null;
  read_at: number | null;
  created_at: number;
}
interface EnvRow {
  id: string;
  repo_id: string;
  name: string;
}
interface GitHubScopePreference {
  key: string;
  type: "account" | "repository";
  org_id: string;
  repo_id: string | null;
  label: string;
  included: boolean;
  overridden?: boolean;
}
interface SecretMeta {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  service: string;
  endpoints_json: string | null;
  nickname: string;
  key_length: number;
  rate_per_minute: number;
  high_risk: number;
  org_visibility: "selected" | "all";
  selected_repo_ids_json: string;
  selected_org_ids_json: string;
  version: number;
  org_slug: string;
  repo_name: string | null;
  env_name: string | null;
  updated_at?: number | null;
  last_used_at?: number | null;
  last_provider_401_at?: number | null;
}
interface TrapTokenRow {
  id: string;
  device_id: string;
  label: string;
  created_at: number;
  triggered_at: number | null;
  triggered_ip: string | null;
  revoked_at: number | null;
}
interface DeviceRow {
  id: string;
  name: string;
  os?: string;
  scopes_json: string;
  ip_created: string;
  last_ip: string;
  last_seen_at: number;
  expires_at: number | null;
  max_calls?: number | null;
  calls_used?: number;
  policy_preset?: DevicePolicyPreset;
  allowed_services_json?: string | null;
  daily_call_limit?: number | null;
  daily_calls_used?: number;
  daily_calls_day?: string | null;
  github_repo_only?: number;
  daily_spend_limit_micro_usd?: number | null;
  daily_spend_used_micro_usd?: number;
  daily_spend_day?: string | null;
  storage_backend?: string | null;
  cli_version?: string | null;
  revoked_at: number | null;
  quiet_deny_until?: number | null;
}
interface AuditRow {
  id: string;
  ts: number;
  actor_type: string;
  actor_id: string;
  ip: string;
  scope: string;
  service: string;
  method: string;
  path: string;
  status: number;
  outcome: string;
}
type Tab = "vault" | "security" | "settings";

const builtInServiceByBrand: Record<string, string> = {
  "brand-0001": "openai", "brand-0021": "deepseek", "brand-0014": "tavily",
  "brand-0008": "elevenlabs", "brand-0178": "resend", "brand-0076": "stripe",
  "brand-0250": "cloudflare", "brand-0406": "github", "brand-0841": "geocoding",
  "brand-0547": "gsc", "brand-0548": "pagespeed", "brand-0908": "pexels",
  "brand-0930": "steam", "brand-0905": "twitch", "brand-0183": "discord", "brand-0898": "youtube",
  "brand-0907": "vimeo", "brand-0926": "tmdb", "brand-0928": "watchmode", "brand-0040": "runway",
  "brand-0041": "luma", "brand-0043": "heygen", "brand-0044": "synthesia", "brand-0011": "replicate",
  "brand-0012": "stability", "brand-0010": "assemblyai", "brand-0009": "deepgram", "brand-0105": "gumroad",
  "brand-0002": "anthropic",
  "brand-0003": "gemini",
  "brand-0004": "huggingface",
  "brand-0005": "openrouter",
  "brand-0007": "mistral",
  "brand-0015": "perplexity",
  "brand-0016": "groq",
  "brand-0022": "xai",
  "brand-0031": "fal",
  "brand-0036": "ideogram",
  "brand-0037": "flux",
  "brand-0038": "recraft",
  "brand-0039": "leonardo",
  "brand-0046": "cartesia",
  "brand-0103": "lemonsqueezy",
  "brand-0185": "whatsapp",
  "brand-0211": "kit",
  "brand-0212": "beehiiv",
  "brand-0568": "notion",
  "brand-0569": "airtable",
  "brand-0580": "webflow",
  "brand-0581": "typeform",
  "brand-0624": "figma",
  "brand-0639": "bitly",
  "brand-0686": "meta-ads",
  "brand-0741": "etsy",
  "brand-0891": "sketchfab",
  "brand-0899": "x-twitter",
  "brand-0900": "facebook",
  "brand-0902": "linkedin",
  "brand-0904": "pinterest",
  "brand-0931": "riot-europe",
  "brand-0049": "speechmatics",
  "brand-0050": "rev-ai",
  "brand-0051": "gladia",
  "brand-0052": "lemonfox",
  "brand-0619": "fireflies",
  "brand-0620": "recall-ai",
  "brand-0048": "murf",
  "brand-0045": "d-id",
  "brand-0224": "vapi",
  "brand-0226": "retell",
  "brand-0225": "bland",
  "brand-0192": "telnyx",
  "brand-0313": "daily",
  "brand-0632": "deepl",
  "brand-0276": "google-translate",
  "brand-0017": "together",
  "brand-0018": "fireworks",
  "brand-0019": "cerebras",
  "brand-0020": "sambanova",
  "brand-0006": "cohere",
  "brand-0034": "baseten",
  "brand-0028": "voyage",
  "brand-0029": "jina",
};

const SOURCE_URL = "https://github.com/nooops-dev/nooops";
const LICENSE_URL = `${SOURCE_URL}/blob/main/LICENSE`;
const INVITE_KEY = "nooops.invite";

/** Invite links carry the code after the #. Keep it for this tab only, and take it out of the address bar. */
function takeInviteCode(): string {
  const code = /^#invite=([A-Za-z0-9-]{1,64})$/.exec(window.location.hash)?.[1];
  try {
    if (code) {
      sessionStorage.setItem(INVITE_KEY, code);
      window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    }
    return code ?? sessionStorage.getItem(INVITE_KEY) ?? "";
  } catch {
    return code ?? "";
  }
}

type PublicView = "login" | "register" | "forgot" | "reset";

function viewFromPath(pathname: string): PublicView {
  if (pathname === "/forgot-password") return "forgot";
  if (pathname === "/reset-password") return "reset";
  if (pathname === "/register" || pathname === "/signup") {
    return "register";
  }
  return "login";
}

function formatPairingCode(value: string): string {
  const code = value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
  return code.length > 4 ? `${code.slice(0, 4)}-${code.slice(4)}` : code;
}

function parseAllowedServicesInput(raw: string): string[] | null {
  const items = Array.from(
    new Set(
      raw
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    ),
  );
  return items.length > 0 ? items : null;
}

function formatAllowedServicesText(json: string | null | undefined): string {
  if (!json) return "";
  try {
    const parsed = JSON.parse(json) as unknown;
    return Array.isArray(parsed) ? parsed.filter((s): s is string => typeof s === "string").join(", ") : "";
  } catch {
    return "";
  }
}

function GitHubRepoRestriction({ checked, onChange }: { checked: boolean; onChange: (value: boolean) => void }) {
  return (
    <label className="flex items-start gap-2 text-xs">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <strong>Limit GitHub API paths to the selected repository</strong>
        <span className="block mt-1 text-ink-secondary">
          Allows only api.github.com/repos/owner/repo paths matching the current scope.
          Blocks GraphQL and account routes. Use a fine-grained GitHub token too.
        </span>
      </span>
    </label>
  );
}

function formatPolicyLabel(preset: DevicePolicyPreset | undefined): string {
  if (preset === "read-only") return "Read-only";
  if (preset === "developer") return "Developer";
  return "Full access";
}

function getTodayDailyCalls(d: DeviceRow): number {
  const todayUtc = new Date().toISOString().slice(0, 10);
  return d.daily_calls_day === todayUtc ? (d.daily_calls_used ?? 0) : 0;
}

function getTodayDailySpendMicroUsd(d: DeviceRow): number {
  const todayUtc = new Date().toISOString().slice(0, 10);
  return d.daily_spend_day === todayUtc ? (d.daily_spend_used_micro_usd ?? 0) : 0;
}

function formatUsdMicro(microUsd: number): string {
  return `$${(microUsd / 1_000_000).toFixed(microUsd % 10000 === 0 ? 2 : 6)}`;
}

function toEpochMs(ts: number): number {
  return ts < 1e12 ? ts * 1000 : ts;
}

function formatClock24(ts: number): string {
  const d = new Date(toEpochMs(ts));
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/** What to call an account on screen. Tools and scopes keep using its slug. */
function accountName(org: Org | null | undefined, fallback = ""): string {
  return org?.is_folders ? "My folders" : org?.slug ?? fallback;
}

/** Stands in for "My folders" until the first folder is made. */
const NO_FOLDERS_YET: Org = { id: "no-folders-yet", slug: "my-folders", display_name: "My folders", is_personal: 0, is_folders: 1 };

function serviceRequiresRepoScope(service: ServiceDef | undefined, endpointOverrides: string | null): boolean {
  return Boolean(service?.non_inheritable || ((service?.id === "github" || service?.id === "cloudflare")
    && !isReadOnly(endpointOverrides)));
}

function secretIsAssignedToRepo(secret: SecretMeta, repoId: string, service?: ServiceDef, repoOrgId?: string): boolean {
  if (secret.repo_id) return secret.repo_id === repoId;
  if (secret.org_visibility === "all" && repoOrgId === secret.org_id && !serviceRequiresRepoScope(service, secret.endpoints_json)) return true;
  if (repoOrgId && selectedOrgsForSecret(secret).includes(repoOrgId)) return true;
  try { return (JSON.parse(secret.selected_repo_ids_json || "[]") as string[]).includes(repoId); } catch { return false; }
}

function selectedReposForSecret(secret: SecretMeta): string[] {
  if (secret.repo_id) return [secret.repo_id];
  try {
    const parsed = JSON.parse(secret.selected_repo_ids_json || "[]") as unknown;
    return Array.isArray(parsed) && parsed.every((id) => typeof id === "string") ? parsed : [];
  } catch { return []; }
}

function selectedOrgsForSecret(secret: SecretMeta): string[] {
  try {
    const parsed = JSON.parse(secret.selected_org_ids_json || "[]") as unknown;
    return Array.isArray(parsed) && parsed.every((id) => typeof id === "string") ? parsed : [];
  } catch { return []; }
}

const MIN_SCOPE_SIDEBAR_WIDTH = 220;
const MAX_SCOPE_SIDEBAR_WIDTH = 420;

const GITHUB_ERROR_MESSAGES: Record<string, string> = {
  access_denied: "GitHub authorization was canceled. No account was connected.",
  state_invalid: "GitHub sign-in session expired or was invalid. Please try again.",
  exchange_failed: "Could not complete GitHub authorization. Please try again.",
  not_configured: "GitHub OAuth is not configured on this server.",
  oauth_failed: "GitHub connection failed. Please try again.",
  sync_failed: "GitHub connected, but syncing repositories failed. Please try again.",
};

const DEVICE_POLICY_RANK: Record<DevicePolicyPreset, number> = {
  "read-only": 0,
  developer: 1,
  full: 2,
};

function exportAuditCsv(entries: AuditRow[]) {
  const columns: Array<[string, (entry: AuditRow) => string | number]> = [
    ["Timestamp", (entry) => new Date(entry.ts).toISOString()],
    ["Actor type", (entry) => entry.actor_type],
    ["Actor ID", (entry) => entry.actor_id],
    ["IP address", (entry) => entry.ip],
    ["Scope", (entry) => entry.scope],
    ["Service", (entry) => entry.service],
    ["Method", (entry) => entry.method],
    ["Path", (entry) => entry.path],
    ["Status", (entry) => entry.status],
    ["Outcome", (entry) => entry.outcome],
  ];
  const escape = (value: string | number | null | undefined) => {
    const s = sanitizeSingleLineText(String(value ?? ""));
    const safe = /^\s*[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return `"${safe.replaceAll('"', '""')}"`;
  };
  const csv = [columns.map(([heading]) => escape(heading)).join(","), ...entries.map((entry) => columns.map(([, value]) => escape(value(entry))).join(","))].join("\r\n");
  const url = URL.createObjectURL(new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `nooops-audit-${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

function formatAuditTime(timestamp: number, _units: UnitSystem = "intl"): string {
  const date = new Date(timestamp);
  const h24 = String(date.getHours()).padStart(2, "0");
  const min = String(date.getMinutes()).padStart(2, "0");
  const sec = String(date.getSeconds()).padStart(2, "0");
  return `${h24}:${min}:${sec}`;
}

function formatDateTime24(timestampMs: number, includeSeconds = true, units: UnitSystem = "intl"): string {
  const date = new Date(timestampMs);
  const h24 = String(date.getHours()).padStart(2, "0");
  const min = String(date.getMinutes()).padStart(2, "0");
  const sec = String(date.getSeconds()).padStart(2, "0");
  const time = includeSeconds ? `${h24}:${min}:${sec}` : `${h24}:${min}`;
  return `${formatDateIntl(timestampMs, units)} ${time}`;
}

// Native modality keeps the background inert and restores focus on dismissal.
function Modal({ label, close, children, fullScreen = false }: {
  label: string;
  close: () => void;
  children: React.ReactNode;
  fullScreen?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={label}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      className={`m-auto border-0 bg-transparent text-inherit overscroll-contain backdrop:bg-black/75 backdrop:backdrop-blur-sm ${
        fullScreen
          ? "w-full h-dvh max-w-none max-h-none p-0"
          : "w-full max-w-[30rem] max-h-dvh p-4 overflow-y-auto"
      }`}
    >
      {children}
    </dialog>
  );
}

function useDisclosure() {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);

  function dismiss() {
    setOpen(false);
    trigger.current?.focus();
  }

  const containerProps = {
    onBlur(event: React.FocusEvent<HTMLDivElement>) {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    },
    onKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
      if (open && event.key === "Escape") {
        event.preventDefault();
        dismiss();
      }
    },
  };
  return { open, setOpen, dismiss, trigger, containerProps };
}

function ScopePanel({ open, close, children, width, setWidth, footer }: {
  open: boolean;
  close: () => void;
  children: React.ReactNode;
  width: number;
  setWidth: React.Dispatch<React.SetStateAction<number>>;
  footer?: React.ReactNode;
}) {
  const dragX = useRef<number | null>(null);
  return open ? (
    <Modal label="Scopes" fullScreen close={close}>
      <div className="flex h-dvh min-h-0 flex-col gap-4 overflow-hidden p-4 bg-[#060F16]/98">{children}</div>
    </Modal>
  ) : (
    <>
    <div aria-hidden="true" className="hidden lg:block" style={{ width: `${width}px` }} />
    <aside aria-label="Scopes" style={{ width: `${width}px`, top: "59px", bottom: "28px" }} className="fixed left-0 z-20 hidden min-h-0 overflow-hidden border-r border-[#29313A] bg-[#060F16]/95 p-4 lg:flex lg:flex-col lg:justify-between lg:gap-4">
      <div className="-m-1 min-h-0 flex-1 flex flex-col overflow-y-auto p-1">
        {children}
      </div>
      {footer && <div className="shrink-0">{footer}</div>}
      <div
        role="separator"
        aria-label="Resize scope sidebar"
        aria-orientation="vertical"
        aria-valuemin={220}
        aria-valuemax={420}
        aria-valuenow={width}
        aria-valuetext={`${width} pixels wide`}
        tabIndex={0}
        title="Drag to resize sidebar"
        onPointerDown={(event) => {
          event.currentTarget.setPointerCapture(event.pointerId);
          dragX.current = event.clientX;
        }}
        onPointerMove={(event) => {
          if (dragX.current === null) return;
          const delta = event.clientX - dragX.current;
          dragX.current = event.clientX;
          setWidth((current) => Math.max(220, Math.min(420, current + delta)));
        }}
        onPointerUp={() => { dragX.current = null; }}
        onPointerCancel={() => { dragX.current = null; }}
        onKeyDown={(event) => {
          if (event.key === "ArrowRight") { event.preventDefault(); setWidth((current) => Math.min(420, current + 16)); }
          if (event.key === "ArrowLeft") { event.preventDefault(); setWidth((current) => Math.max(220, current - 16)); }
          if (event.key === "Home") { event.preventDefault(); setWidth(220); }
          if (event.key === "End") { event.preventDefault(); setWidth(420); }
        }}
        className="absolute right-0 top-0 z-30 flex h-full w-2 touch-none cursor-col-resize items-center justify-center after:h-full after:w-px after:bg-transparent after:transition-colors hover:after:bg-[#4BE277]/70 focus-visible:after:bg-[#4BE277]"
      />
    </aside>
    </>
  );
}

function RiskMark() {
  return <span role="img" aria-label="High risk" title="High risk"><AlertTriangle className="h-4 w-4 text-[#FFB4AB]" /></span>;
}

function SecretOptions({draft, orgs, repos, owner, sharing, toggle, ids, setIds, accounts = [], setAccounts, risk, setRisk, rate, setRate, forceOpen = false, children, actions}: {
  draft: ReturnType<typeof useServiceDraft>;
  orgs: Org[]; repos: Repo[]; owner: string; sharing: boolean; toggle: (checked: boolean) => void;
  ids: string[]; setIds: (ids: string[]) => void; accounts?: string[]; setAccounts?: (ids: string[]) => void;
  risk: boolean; setRisk: (value: boolean) => void; rate: string; setRate: (value: string) => void;
  forceOpen?: boolean; children?: React.ReactNode; actions: React.ReactNode;
}) {
  const [open, setOpen] = useState(forceOpen);
  useEffect(() => {
    if (forceOpen) setOpen(true);
  }, [forceOpen]);
  const [filter, setFilter] = useState("");
  const [expanded, setExpanded] = useState<string[]>([owner]);
  const query = filter.trim().toLowerCase();
  const summary = [sharing && ids.length && ids.length + (ids.length === 1 ? " repository" : " repositories"),
    sharing && accounts.length && accounts.length + (accounts.length === 1 ? " account" : " accounts"), rate && rate + "/min per device"].filter(Boolean).join(" · ");
  const change = (list: string[], id: string) => list.includes(id) ? list.filter(item => item !== id) : [...list, id];
  const groups = orgs.map(org => ({org, items: repos.filter(repo => repo.org_id === org.id &&
    (org.slug + "/" + repo.name).toLowerCase().includes(query))})).filter(({org, items}) => items.length || org.slug.toLowerCase().includes(query));
  return <div className="grid grid-cols-1 items-center gap-3 text-xs sm:grid-cols-[minmax(0,1fr)_auto]">
    <button type="button" aria-expanded={open} onClick={event => { const cap = event.currentTarget.form?.querySelector<HTMLInputElement>('input[type="number"]'); if (open && cap && !cap.reportValidity()) return; setOpen(!open); }} className="flex min-h-8 items-center gap-2 justify-self-start text-sm font-medium">
      <ChevronRight className={open ? "h-4 w-4 rotate-90" : "h-4 w-4"}/>Advanced options
      {!open && summary && <span className="text-xs font-normal text-[#A3ACB6]">{summary}</span>}
    </button>
    {open && <div className={sharing ? "grid gap-5 sm:col-span-2 sm:grid-cols-[3fr_2fr] sm:pl-6" : "flex flex-wrap items-center gap-x-6 gap-y-2 sm:col-span-2 sm:pl-6"}>
      <div className="min-w-0 space-y-2">
        <label className="flex min-h-7 cursor-pointer items-center gap-2">
          <input type="checkbox" checked={sharing} onChange={e => toggle(e.target.checked)}/>Use this same key in selected repositories and folders
        </label>
        {sharing && <>
          <label className="relative block">
            <Search className="absolute left-3 top-2 h-4 w-4 text-[#A3ACB6]"/>
            <input type="search" aria-label="Search repositories" placeholder="Search repositories…" value={filter} onChange={e => { setFilter(e.target.value); setExpanded(e.target.value.trim() ? orgs.map(org => org.id) : [owner]); }} className="w-full rounded-md border border-[#29313A] bg-[#060F16] py-1.5 pl-9 pr-2"/>
          </label>
          <div className="scope-tree-scroll max-h-48 overflow-y-auto overscroll-contain pr-2">
            {groups.map(({org, items}) => {
              const visible = expanded.includes(org.id);
              const count = repos.filter(r => r.org_id === org.id && ids.includes(r.id)).length;
              const Icon = org.is_folders ? FolderOpen : org.is_personal ? User : Building2;
              return <div key={org.id}>
                <button type="button" aria-expanded={visible} onClick={() => { setExpanded(change(expanded, org.id)); }} className="flex min-h-8 w-full items-center gap-2 text-left">
                  <ChevronRight className={visible ? "h-3 w-3 rotate-90" : "h-3 w-3"}/><Icon className="h-4 w-4 text-[#A3ACB6]"/>{accountName(org)}
                  <span className="ml-auto text-[#4BE277]">{accounts.includes(org.id) ? "All" : count ? count + " selected" : ""}</span>
                </button>
                {visible && <div className="ml-2 grid grid-cols-2 gap-x-3 border-l border-[#29313A] pl-4">
                  {setAccounts && <label className="col-span-2 flex min-h-7 items-center gap-2"><input type="checkbox" checked={accounts.includes(org.id)} onChange={() => setAccounts(change(accounts, org.id))}/>{org.is_folders ? "All folders" : "All repositories"}</label>}
                  {items.map(repo => <label key={repo.id} className="flex min-h-7 min-w-0 cursor-pointer items-center gap-2">
                    <input type="checkbox" checked={ids.includes(repo.id) || accounts.includes(org.id)} disabled={accounts.includes(org.id)} onChange={() => setIds(change(ids, repo.id))}/>
                    <span className="truncate" title={repo.name}>{repo.name}</span>
                  </label>)}
                </div>}
              </div>;
            })}
            {!groups.length && <p>No matching repositories</p>}
          </div>
          {!ids.length && !accounts.length && <p role="alert">Choose at least one repository.</p>}
        </>}
      </div>
      <div className={sharing ? "space-y-3 sm:border-l sm:border-[#29313A] sm:pl-5" : "contents"}>
        {draft.newService && <div className="flex flex-wrap items-center gap-4">
          <span className="text-[#A3ACB6]">Method <span className="text-[#DAE3EE]">Auto</span></span>
          <label className="flex min-h-8 cursor-pointer items-center gap-2">
            <input type="checkbox" checked={draft.accessPreset === "read"} onChange={e => draft.setAccessPreset(e.target.checked ? "read" : "full")}/>
            Read only
          </label>
        </div>}
        <label className={sharing ? "block" : "flex flex-wrap items-center gap-2"}>
          <span className={sharing ? "block min-h-7 pt-1" : ""}>Proxy call cap {sharing && <span className="text-[#A3ACB6]">(optional)</span>}</span>
          <span className={sharing ? "mt-2 flex items-center gap-2" : "flex items-center gap-2"}><input type="number" min="1" placeholder="No cap" value={rate} onInvalid={() => setOpen(true)} onChange={e => setRate(e.target.value)} className="w-24 rounded-md border border-[#29313A] bg-[#060F16] px-3 py-1.5"/>calls/min per device</span>
          {sharing && <span className="mt-2 block text-[#A3ACB6]">Leave blank for no cap.</span>}
        </label>
        <label className={sharing ? "flex cursor-pointer items-center gap-2 border-t border-[#29313A] pt-3" : "flex min-h-8 cursor-pointer items-center gap-2"}>
          <input type="checkbox" checked={risk} onChange={e => setRisk(e.target.checked)}/>High risk {risk && <RiskMark/>}
        </label>
      </div>
      {!sharing && children && <div className="w-full">{children}</div>}
    </div>}
    <div className={open ? "sm:col-span-2" : ""}>{actions}</div>
  </div>;
}

function savedAccess(secret: SecretMeta) {
  return isReadOnly(secret.endpoints_json) ? "read" : "full";
}

function useServiceDestination(currentUrl?: string) {
  const [baseUrl, setBaseUrl] = useState(currentUrl ?? "");
  const [confirmedUrl, setConfirmedUrl] = useState("");
  const review = reviewServiceDestination(baseUrl, confirmedUrl, currentUrl);
  function changeUrl(value: string) {
    setBaseUrl(value);
    setConfirmedUrl("");
  }
  return { ...review, baseUrl, changeUrl, currentUrl, confirmedUrl, setConfirmedUrl };
}

function DestinationReview({ review, inUseCount = 0 }: {
  review: ReturnType<typeof useServiceDestination>;
  inUseCount?: number;
}) {
  const { baseUrl, destination, changed, currentUrl, confirmedUrl, setConfirmedUrl } = review;
  if (!baseUrl.trim() || !changed) return null;
  if (!destination) {
    return <p className="text-xs text-warn">Enter an HTTPS URL without credentials, a custom port, query or fragment.</p>;
  }
  return (
    <div className="glass-well rounded-lg p-3 space-y-2 text-xs">
      {currentUrl && <p className="break-all text-ink-secondary">Current URL <code>{currentUrl}</code></p>}
      <p className="break-all text-warn">Send credentials to <code>{destination}</code></p>
      <p>This service receives the real API key and can disguise it in a response.
        {inUseCount > 0 && ` This change affects ${inUseCount} saved ${inUseCount === 1 ? "key" : "keys"}.`}</p>
      <label className="flex gap-2 items-start">
        <input type="checkbox" required checked={confirmedUrl === destination}
          onChange={(e) => setConfirmedUrl(e.target.checked ? destination : "")} />
        I verified the domain and path and trust this service with my credentials.
      </label>
    </div>
  );
}

function useServiceDraft() {
  const [newService, setNewService] = useState("");
  const serviceMenu = useDisclosure();
  const [serviceFilter, setServiceFilter] = useState("");
  const [accessPreset, setAccessPreset] = useState<"read" | "full">("full");
  const [customName, setCustomName] = useState("");
  const review = useServiceDestination();
  const canSaveService = newService === "__custom__" ? Boolean(review.fields) : Boolean(newService);
  const [customAuthHeader, setCustomAuthHeader] = useState("Authorization");
  const [customAuthPrefix, setCustomAuthPrefix] = useState("Bearer ");
  const [customIcon, setCustomIcon] = useState("");
  const [customBrandId, setCustomBrandId] = useState("");
  function reset(id: string, access: "read" | "full") {
    setNewService(id);
    setAccessPreset(access);
    setServiceFilter("");
    serviceMenu.setOpen(false);
    setCustomName("");
    review.changeUrl("");
    setCustomBrandId("");
    setCustomIcon("");
    setCustomAuthHeader("Authorization");
    setCustomAuthPrefix("Bearer ");
  }
  async function resolveService(append: (service: ServiceDef) => void) {
    if (newService !== "__custom__") return newService;
    if (!review.fields) throw new Error("Verify the service destination before saving.");
    const created = await api<{ service: ServiceDef }>("/api/services", {
      method: "POST",
      body: JSON.stringify({ name: customName, ...review.fields, auth_header: customAuthHeader, auth_prefix: customAuthPrefix, icon_data_url: customIcon || undefined, brand_id: customBrandId || undefined }),
    });
    append(created.service);
    setNewService(created.service.id);
    return created.service.id;
  }
  return { reset, resolveService, review, canSaveService, newService, setNewService, serviceMenu, serviceFilter, setServiceFilter, accessPreset, setAccessPreset, customName, setCustomName, customAuthHeader, setCustomAuthHeader, customAuthPrefix, setCustomAuthPrefix, customIcon, setCustomIcon, customBrandId, setCustomBrandId };
}

/** Where to get the key for a built-in service, and what to watch out for. */
function KeyHelp({ id, service, brandId }: { id: string; service?: ServiceDef; brandId?: string }) {
  const homelab = brandId ? homelabServices[brandId] : undefined;
  const url = homelab ? homelab.url : service?.custom ? undefined : service?.signup_url;
  const hint = homelab ? homelab.hint : service?.key_hint;
  if (!url) return null;
  return (
    <p id={id} className="mt-1.5 text-xs leading-relaxed text-[#A3ACB6]">
      {hint && <>{hint} </>}
      <a href={url} target="_blank" rel="noopener noreferrer" className="whitespace-nowrap text-[#4BE277] underline">{homelab ? "About its keys" : "Where to get it"}<span className="sr-only"> (opens in a new tab)</span></a>
    </p>
  );
}

function ServiceFields({draft, catalogue, catalogueMap, newNickname, setNewNickname, newHighRisk, setErr, prefix = ""}: {
  draft: ReturnType<typeof useServiceDraft>; catalogue: ServiceDef[]; catalogueMap: Map<string, ServiceDef>;
  newNickname: string; setNewNickname: (value: string) => void; newHighRisk: boolean; setErr: (message: string) => void; prefix?: string;
}) {
  const { newService, setNewService, serviceMenu, serviceFilter, setServiceFilter, setAccessPreset, customName, setCustomName, customAuthHeader, setCustomAuthHeader, customAuthPrefix, setCustomAuthPrefix, customIcon, setCustomIcon, customBrandId, setCustomBrandId } = draft;
  const { baseUrl: customBaseUrl, changeUrl: setCustomBaseUrl } = draft.review;
  const serviceBrandMatches = useMemo(() => {
    const query = serviceFilter.trim().toLowerCase();
    return serviceBrands
      .filter((brand) => !replacedBrandIds.has(brand.id))
      .filter((brand) => !query || `${brand.name} ${brand.category} ${homelabServices[brand.id] ? "homelab self-hosted" : ""}`.toLowerCase().includes(query))
      .filter((brand) => !catalogueMap.has(builtInServiceByBrand[brand.id] ?? ""))
      .sort((a, b) => query ? Number(!a.name.toLowerCase().startsWith(query)) - Number(!b.name.toLowerCase().startsWith(query)) : a.name.localeCompare(b.name));
  }, [catalogueMap, serviceFilter]);
  const homelab = newService === "__custom__" ? homelabServices[customBrandId] : undefined;
  const brandGroups = [
    { title: "Homelab and self-hosted", brands: serviceBrandMatches.filter((brand) => homelabServices[brand.id]) },
    { title: "Service directory", brands: serviceBrandMatches.filter((brand) => !homelabServices[brand.id]) },
  ].filter((group) => group.brands.length > 0);
  return <>
    <div className="grid gap-3 sm:grid-cols-2">
    <div {...serviceMenu.containerProps} className={`relative ${serviceMenu.open ? "z-30" : ""}`}>
      <label htmlFor={prefix + "service-search"} className="block text-xs text-[#A3ACB6] mb-1">Service</label>
      <div className="relative">
        {newService && !serviceMenu.open && <span className="pointer-events-none absolute inset-y-0 left-3 z-10 flex items-center"><ServiceBrandIcon serviceId={newService === "__custom__" ? "custom" : newService} brandId={customBrandId || catalogueMap.get(newService)?.brand_id} customIcon={newService === "__custom__" ? customIcon : catalogueMap.get(newService)?.icon_data_url} brandName={newService === "__custom__" ? customName : catalogueMap.get(newService)?.name} className="h-5 w-5" /></span>}
        <input
          id={prefix + "service-search"}
          type="search"
          role="combobox"
          aria-label="Search services"
          aria-autocomplete="list"
          aria-expanded={serviceMenu.open}
          aria-controls={serviceMenu.open ? prefix + "service-results" : undefined}
          value={serviceMenu.open ? serviceFilter : newService === "__custom__" ? customName || "Custom service" : catalogueMap.get(newService)?.name ?? ""}
          onFocus={() => { if (!serviceMenu.open) { setServiceFilter(""); serviceMenu.setOpen(true); } }}
          onClick={() => serviceMenu.setOpen(true)}
          onChange={(event) => { serviceMenu.setOpen(true); setServiceFilter(event.target.value); setNewService(""); setCustomBrandId(""); setCustomName(""); setCustomIcon(""); }}
          onKeyDown={(event) => { if (event.key === "Escape" && serviceMenu.open) { event.preventDefault(); serviceMenu.setOpen(false); setServiceFilter(""); } }}
          placeholder="Search services..."
          className={`w-full rounded-lg border border-[#29313A] bg-[#060F16] py-2 text-sm text-[#DAE3EE] placeholder:text-[#A3ACB6] focus:border-[#4BE277] ${newService && !serviceMenu.open ? "pl-11 pr-16" : "px-3 pr-10"}`}
        />
        {newHighRisk && !serviceMenu.open && <span className="absolute right-10 top-1/2 -translate-y-1/2"><RiskMark/></span>}
        <ChevronsUpDown className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#A3ACB6]" />
      </div>
      {serviceMenu.open && (
        <div className="absolute left-0 right-0 top-full z-50 mt-1 rounded-lg border border-[#5A626C] bg-[#141C24] p-1.5 shadow-[0_12px_28px_rgba(0,0,0,0.45)]">
          <div id={prefix + "service-results"} className="service-options overflow-y-auto overscroll-contain" tabIndex={0} role="listbox" aria-label="Service results">
            <button type="button" role="option" aria-selected={newService === "__custom__" && !customBrandId} onClick={() => { setNewService("__custom__"); setAccessPreset("full"); setCustomAuthHeader("Authorization"); setCustomAuthPrefix("Bearer "); setCustomName(""); setCustomBaseUrl(""); setCustomBrandId(""); setCustomIcon(""); serviceMenu.dismiss(); setServiceFilter(""); }} className={`w-full h-10 px-2.5 rounded-md text-left text-xs flex items-center gap-2 ${newService === "__custom__" && !customBrandId ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#4BE277] hover:bg-[#222B33]"}`}>
              <Plus className="w-4 h-4"/><span className="font-medium">Custom service</span><span className="ml-auto text-[#A3ACB6]">Set up your own API</span>
            </button>
            {catalogue
              .filter((s) => s.id !== "github-rw" && s.id !== "cloudflare-rw")
              .filter(
                (s) =>
                  s.name.toLowerCase().includes(serviceFilter.trim().toLowerCase()) ||
                  s.id.toLowerCase().includes(serviceFilter.trim().toLowerCase()),
              )
              .sort((a, b) => a.name.localeCompare(b.name))
              .map((s) => (
                <button
                  key={s.id}
                  role="option"
                  aria-selected={newService === s.id}
                  type="button"
                  onClick={() => {
                    setNewService(s.id);
                    if (s.id !== newService) setAccessPreset("full");
                    setCustomBrandId("");
                    setCustomName("");
                    serviceMenu.dismiss();
                    setServiceFilter("");
                  }}
                  className={`w-full h-10 px-2.5 rounded-md text-left text-xs flex items-center justify-between gap-2 ${
                    newService === s.id
                      ? "bg-[#4BE277]/15 text-[#4BE277] font-medium"
                      : "text-[#DAE3EE] hover:bg-[#222B33]"
                  }`}
                >
                  <span className="flex min-w-0 flex-1 items-center gap-2"><ServiceBrandIcon serviceId={s.id} brandId={s.brand_id} customIcon={s.icon_data_url} brandName={s.name} className="h-5 w-5 shrink-0"/><span className="truncate">{s.name}</span></span>
                  <span className="font-mono text-[11px] text-[#A3ACB6] shrink-0">{s.id}</span>
                </button>
              ))}
            {brandGroups.map((group) => <Fragment key={group.title}>
            <div className="mx-2 my-1 border-t border-[#29313A] pt-1 text-[10px] font-medium uppercase tracking-wider text-[#A3ACB6]">{group.title} · {group.brands.length} results</div>
            {group.brands.map((brand) => <button key={brand.id} type="button" role="option" aria-selected={newService === "__custom__" && customBrandId === brand.id} onClick={() => {
              const builtin = builtInServiceByBrand[brand.id];
              if (builtin && catalogueMap.has(builtin)) {
                setNewService(builtin); setAccessPreset("full");
                setCustomBrandId("");
                setCustomName("");
              } else {
                const preset = homelabServices[brand.id];
                const displayName = (preset?.name ?? brand.name.replace(/\s+APIs?$/i, "")).slice(0, 48);
                setNewService("__custom__"); setAccessPreset("full");
                setCustomName(displayName);
                setCustomAuthHeader(preset?.header ?? "Authorization");
                setCustomAuthPrefix(preset?.prefix ?? "Bearer ");
                setCustomBrandId(brand.id);
                setCustomBaseUrl("");
                setCustomIcon("");
              }
              serviceMenu.dismiss();
              setServiceFilter("");
            }} className={`w-full h-10 px-2.5 rounded-md text-left text-xs flex items-center gap-2 ${newService === "__custom__" && customBrandId === brand.id ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#DAE3EE] hover:bg-[#222B33]"}`}>
              <ServiceBrandIcon serviceId="custom" brandId={brand.id} brandName={brand.name} className="h-5 w-5 shrink-0" />
              <span className="min-w-0 flex-1 truncate">{homelabServices[brand.id]?.name ?? brand.name}</span>
              <span className="max-w-[38%] truncate text-[10px] text-[#A3ACB6]">{homelabServices[brand.id] ? "Your address" : brand.category.split(" (")[0]}</span>
            </button>)}
            </Fragment>)}
            {serviceFilter.trim() && catalogue.filter((s) => s.id !== "github-rw" && s.id !== "cloudflare-rw").every((s) => !`${s.name} ${s.id}`.toLowerCase().includes(serviceFilter.trim().toLowerCase())) && serviceBrandMatches.length === 0 && <p className="px-2 py-3 text-xs text-[#A3ACB6]">No match. Choose Custom service to add it manually.</p>}
          </div>
        </div>
      )}
    </div>
      <div>
        <label htmlFor={prefix + "newNickname"} className="block text-xs text-[#A3ACB6] mb-1">Nickname <span className="text-[#A3ACB6]">(optional)</span></label>
        <input id={prefix + "newNickname"} maxLength={48} value={newNickname} onChange={(e) => setNewNickname(e.target.value)} placeholder="e.g. Personal, Production, Side project" className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm" />
      </div>
    </div>
    {homelab && (
      <section className="rounded-lg border border-[#29313A] bg-[#0B141C]/80 p-3" aria-label={`${homelab.name} setup`}>
        <label className="block text-xs text-[#A3ACB6]">Address of your {homelab.name}<input required type="url" value={customBaseUrl} onChange={(e) => setCustomBaseUrl(e.target.value)} placeholder={exampleAddress(homelab.name)} aria-describedby={prefix + "homelab-address-help"} className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono text-[#DAE3EE]"/></label>
        <p id={prefix + "homelab-address-help"} className="mt-1.5 text-xs leading-relaxed text-[#A3ACB6]">It needs its own https:// name that opens from outside your home. Addresses like 192.168.1.10 or a port like :8080 do not work.</p>
      </section>
    )}
    {newService === "__custom__" && !homelab && (
      <section className="rounded-lg border border-[#29313A] bg-[#0B141C]/80 p-3 space-y-3" aria-label="Custom service setup">
        <div>
          <h3 className="text-sm font-semibold text-[#DAE3EE]">Set up a custom service</h3>
          <p className="mt-1 text-xs text-[#A3ACB6]">Add an HTTPS API and the header used to send its credential. Custom services are restricted to repository scope.</p>
          <p className="mt-1.5 text-xs text-[#FFDDB8]">Only add endpoints you trust: NoOops blocks literal and common encoded echoes, but cannot catch scrambled echoes returned by an adversarial server.</p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="block text-xs text-[#A3ACB6]">Service name<input required maxLength={48} value={customName} onChange={(e) => setCustomName(e.target.value)} placeholder="e.g. Acme Search" className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm text-[#DAE3EE]"/></label>
        <label className="block text-xs text-[#A3ACB6]">API base URL<input required type="url" value={customBaseUrl} onChange={(e) => setCustomBaseUrl(e.target.value)} placeholder="https://api.example.com" className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono text-[#DAE3EE]"/></label>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="block text-xs text-[#A3ACB6]">Authentication header<input required maxLength={64} value={customAuthHeader} onChange={(e) => setCustomAuthHeader(e.target.value)} className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono text-[#DAE3EE]"/></label>
          <label className="block text-xs text-[#A3ACB6]">Header prefix<input maxLength={32} value={customAuthPrefix} onChange={(e) => setCustomAuthPrefix(e.target.value)} placeholder="Leave blank for no prefix" className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono text-[#DAE3EE]"/></label>
        </div>
        <label className="flex items-center gap-3 rounded-md border border-[#29313A] bg-[#141C24] p-2.5 text-xs text-[#A3ACB6] cursor-pointer hover:border-[#5A626C]">
          <ServiceBrandIcon serviceId="custom" brandId={customBrandId} brandName={customName} customIcon={customIcon} className="h-9 w-9 shrink-0" />
          <span className="flex-1"><span className="block text-[#DAE3EE]">Add an icon</span><span>PNG, JPEG or WebP · under 64 KB</span></span>
          <input type="file" accept="image/png,image/jpeg,image/webp" className="sr-only" onChange={(e) => { const input = e.currentTarget; readServiceIconFile(input.files?.[0], setCustomIcon, setErr, () => { input.value = ""; }); }}/>
        </label>
      </section>
    )}
    {newService === "__custom__" && <DestinationReview review={draft.review} />}
  </>;
}

function readServiceIconFile(
  file: File | undefined,
  onLoad: (dataUrl: string) => void,
  onError: (msg: string) => void,
  resetInput?: () => void,
) {
  if (!file) return;
  if (file.size > 64 * 1024) {
    onError("Choose an icon smaller than 64 KB.");
    resetInput?.();
    return;
  }
  const reader = new FileReader();
  reader.onload = () => onLoad(typeof reader.result === "string" ? reader.result : "");
  reader.readAsDataURL(file);
}

function ServiceBrandPicker({
  brandId,
  onSelectBrand,
}: {
  brandId: string;
  onSelectBrand: (brand: (typeof serviceBrands)[number]) => void;
}) {
  const [brandQuery, setBrandQuery] = useState("");
  const brandMenu = useDisclosure();
  const matches = useMemo(() => {
    const q = brandQuery.trim().toLowerCase();
    return serviceBrands
      .filter((b) => !q || `${b.name} ${b.category}`.toLowerCase().includes(q))
      .slice(0, 60);
  }, [brandQuery]);
  const selected = brandId ? serviceBrands.find((b) => b.id === brandId) : undefined;
  return (
    <div {...brandMenu.containerProps} className={`relative ${brandMenu.open ? "z-30" : ""}`}>
      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#A3ACB6]" />
        <input
          type="text"
          value={brandMenu.open ? brandQuery : selected?.name ?? ""}
          onFocus={() => { setBrandQuery(""); brandMenu.setOpen(true); }}
          onChange={(e) => { setBrandQuery(e.target.value); brandMenu.setOpen(true); }}
          placeholder="Or pick a directory brand icon..."
          aria-label="Pick a directory brand icon"
          className="ui-input w-full pl-8 pr-8 py-2 text-xs text-[#DAE3EE]"
        />
        <ChevronsUpDown className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#A3ACB6]" />
      </div>
      {brandMenu.open && (
        <div className="absolute left-0 right-0 top-full z-50 mt-1 rounded-lg border border-[#5A626C] bg-[#141C24] p-1.5 shadow-[0_12px_28px_rgba(0,0,0,0.45)]">
          <div className="service-options overflow-y-auto overscroll-contain" role="listbox" aria-label="Brand directory results">
            {matches.length === 0 ? (
              <p className="px-2 py-3 text-xs text-[#A3ACB6]">No matching brand icons found.</p>
            ) : matches.map((brand) => (
              <button
                key={brand.id}
                type="button"
                role="option"
                aria-selected={brandId === brand.id}
                onClick={() => {
                  onSelectBrand(brand);
                  brandMenu.dismiss();
                  setBrandQuery("");
                }}
                className={`w-full h-9 px-2.5 rounded-md text-left text-xs flex items-center gap-2 ${brandId === brand.id ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#DAE3EE] hover:bg-[#222B33]"}`}
              >
                <ServiceBrandIcon serviceId="custom" brandId={brand.id} brandName={brand.name} className="h-5 w-5 shrink-0" />
                <span className="min-w-0 flex-1 truncate">{brand.name}</span>
                <span className="max-w-[38%] truncate text-[10px] text-[#A3ACB6]">{brand.category.split(" (")[0]}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function CustomServiceEditor({
  initial,
  inUseCount = 0,
  onSave,
  onCancel,
  onError,
}: {
  initial?: ServiceDef;
  inUseCount?: number;
  onSave: (service: ServiceDef) => void;
  onCancel: () => void;
  onError: (msg: string) => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const review = useServiceDestination(initial?.base_url);
  const [authHeader, setAuthHeader] = useState(initial?.auth_header ?? "Authorization");
  const [authPrefix, setAuthPrefix] = useState(initial?.auth_prefix ?? "Bearer ");
  const [iconDataUrl, setIconDataUrl] = useState(initial?.icon_data_url ?? "");
  const [brandId, setBrandId] = useState(initial?.brand_id ?? "");
  const [totpCode, setTotpCode] = useState("");
  const [saving, setSaving] = useState(false);

  const needsServiceStepUp = Boolean(initial && (
    review.changed ||
    (authHeader.trim() || "Authorization") !== (initial.auth_header ?? "Authorization") ||
    authPrefix !== (initial.auth_prefix ?? "")
  ));
  const selectedBrand = brandId ? serviceBrands.find((b) => b.id === brandId) : undefined;
  const iconSourceLabel = iconDataUrl
    ? "Custom uploaded icon"
    : selectedBrand
      ? `Brand icon: ${selectedBrand.name}`
      : "Auto initials";

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!review.fields) return;
    setSaving(true);
    onError("");
    try {
      const payload = {
        name: name.trim(),
        ...review.fields,
        auth_header: authHeader.trim() || "Authorization",
        auth_prefix: authPrefix,
        icon_data_url: iconDataUrl || undefined,
        brand_id: brandId || undefined,
        ...(needsServiceStepUp ? { totp_code: totpCode } : {}),
      };
      const res = await api<{ service: ServiceDef }>(
        initial ? `/api/services/${encodeURIComponent(initial.id)}` : "/api/services",
        { method: initial ? "PATCH" : "POST", body: JSON.stringify(payload) },
      );
      onSave(res.service);
    } catch (ex) {
      onError(ex instanceof Error ? ex.message : "Could not save custom service");
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={(e) => void handleSubmit(e)} className="glass-well rounded-xl p-3.5 sm:p-4 space-y-3.5">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[#DAE3EE]">
          {initial ? `Edit ${initial.name}` : "Add custom service"}
        </h3>
        {!initial && (
          <span className="text-[11px] text-[#A3ACB6]">Custom services remain restricted to repository scope</span>
        )}
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="block text-xs text-[#A3ACB6]">Service name
          <input required maxLength={48} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Acme Search" className="ui-input mt-1 w-full px-3 py-2 text-sm text-[#DAE3EE]" />
        </label>
        <label className="block text-xs text-[#A3ACB6]">API base URL
          <input required type="url" value={review.baseUrl} onChange={(e) => { review.changeUrl(e.target.value); setTotpCode(""); }} placeholder="https://api.example.com" className="ui-input mt-1 w-full px-3 py-2 text-sm font-mono text-[#DAE3EE]" />
        </label>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="block text-xs text-[#A3ACB6]">Authentication header
          <input required maxLength={64} value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm font-mono text-[#DAE3EE]" />
        </label>
        <label className="block text-xs text-[#A3ACB6]">Header prefix
          <input maxLength={32} value={authPrefix} onChange={(e) => setAuthPrefix(e.target.value)} placeholder="Leave blank for no prefix" className="ui-input mt-1 w-full px-3 py-2 text-sm font-mono text-[#DAE3EE]" />
        </label>
      </div>
      <div className="rounded-lg border border-[#29313A] bg-[#0B141C]/80 p-3 space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <ServiceBrandIcon
            serviceId={initial?.id ?? "custom"}
            brandId={brandId || undefined}
            brandName={name || initial?.name || "API"}
            customIcon={iconDataUrl || undefined}
            className="h-10 w-10 shrink-0"
          />
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-[#DAE3EE]">{iconSourceLabel}</div>
            <div className="text-[11px] text-[#A3ACB6]">Upload PNG, JPEG or WebP (under 64 KB) or select a directory icon.</div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <label className="ui-btn-secondary inline-flex min-h-8 cursor-pointer items-center gap-1.5 px-3 py-1.5 text-xs">
              <Upload className="h-3.5 w-3.5" />{iconDataUrl ? "Replace image" : "Upload icon"}
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="sr-only"
                onChange={(e) => {
                  const input = e.currentTarget;
                  readServiceIconFile(
                    input.files?.[0],
                    (url) => setIconDataUrl(url),
                    onError,
                    () => { input.value = ""; },
                  );
                }}
              />
            </label>
            {(iconDataUrl || brandId) && (
              <button
                type="button"
                onClick={() => { setIconDataUrl(""); setBrandId(""); }}
                className="inline-flex min-h-8 items-center gap-1 rounded-lg border border-[#29313A] px-2.5 text-xs text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#DAE3EE]"
              >
                <X className="h-3.5 w-3.5" />Clear icon
              </button>
            )}
          </div>
        </div>
        <ServiceBrandPicker
          brandId={brandId}
          onSelectBrand={(brand) => {
            setBrandId(brand.id);
            setIconDataUrl("");
            if (!name.trim()) setName(brand.name.replace(/\s+APIs?$/i, "").slice(0, 48));
          }}
        />
      </div>
      <DestinationReview review={review} inUseCount={inUseCount} />
      {needsServiceStepUp && (
        <div className="rounded-lg border border-[#FFB95F]/40 bg-[#FFB95F]/10 p-3 space-y-2">
          <p className="text-xs text-[#FFB95F]">
            Changing the destination or authentication settings requires a fresh 6-digit authenticator code.
          </p>
          <input
            aria-label="6-digit authenticator code to confirm service change"
            autoComplete="off"
            value={totpCode}
            onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            inputMode="numeric"
            placeholder="000 000"
            className="ui-code-input w-44 focus:border-[#FFB95F]"
            required
          />
        </div>
      )}
      <div className="flex justify-end gap-2 border-t border-[#29313A] pt-3">
        <button type="button" disabled={saving} onClick={onCancel} className="ui-btn-secondary px-3 py-2 text-xs disabled:opacity-50">
          Cancel
        </button>
        <button type="submit" disabled={saving || !review.fields || (needsServiceStepUp && totpCode.length !== 6)} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
          {saving ? "Saving…" : initial ? "Save changes" : "Add service"}
        </button>
      </div>
    </form>
  );
}

/** How long one code covers when dragging keys between folders. */
const MOVE_PROMPTS: DropdownOption<number>[] = [{ value: 0, label: "Every time" }, { value: 60, label: "Once a minute" }, { value: 180, label: "Every 3 minutes" }, { value: 300, label: "Every 5 minutes" }, { value: 600, label: "Every 10 minutes" }, { value: -1, label: "Never" }];

export default function App() {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const sessionGeneration = useRef(0);
  const wasAuthenticatedRef = useRef(false);
  const [err, setErr] = useState("");
  const [publicView, setPublicView] = useState<PublicView>(() => viewFromPath(window.location.pathname));
  const savedWorkspace = (() => {
    try { return JSON.parse(localStorage.getItem("nooops-workspace") ?? "{}"); }
    catch { return {}; }
  })() as { tab?: string; securitySection?: AccessSection; orgId?: string; repoId?: string | null; envId?: string | null; openOrgs?: string[]; hiddenOrgIds?: string[]; hiddenRepoIds?: string[] };
  const legacySecurityTab: AccessSection | null =
    savedWorkspace.tab === "approve" || savedWorkspace.tab === "devices" ? "devices" : savedWorkspace.tab === "audit" ? "audit" : null;
  const savedSec = savedWorkspace.securitySection as string | undefined;
  const normalizedSavedSec: AccessSection =
    savedSec === "rules" ? "rules" : savedSec === "audit" ? "audit" : savedSec === "approvals" ? "approvals" : "devices";
  const [initialPairCode] = useState<string>(() => {
    const qs = new URLSearchParams(window.location.search);
    const raw = qs.get("code") ?? "";
    if (qs.has("code")) {
      qs.delete("code");
      const nextSearch = qs.toString();
      window.history.replaceState(
        window.history.state,
        "",
        `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`,
      );
    }
    return formatPairingCode(raw);
  });
  const initialUrlCodeRef = useRef<string>(initialPairCode);
  const hasInitialCodeParam = initialPairCode.length > 0;
  const [tab, setTab] = useState<Tab>(
    window.location.pathname === "/approve" || hasInitialCodeParam || legacySecurityTab ? "security" : savedWorkspace.tab === "settings" ? "settings" : savedWorkspace.tab === "security" ? "security" : "vault",
  );
  const [securitySection, setSecuritySection] = useState<AccessSection>(
    window.location.pathname === "/approve" || hasInitialCodeParam ? "devices" : (legacySecurityTab ?? normalizedSavedSec),
  );
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("personal");
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [sshRefreshSignal, setSshRefreshSignal] = useState(0);
  const [sshHostCount, setSshHostCount] = useState(0);
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [resendMsg, setResendMsg] = useState("");
  const [sessionExpiredBanner, setSessionExpiredBanner] = useState(false);
  const [lookingUpCode, setLookingUpCode] = useState(false);
  const [revokingDeviceId, setRevokingDeviceId] = useState<string | null>(null);
  const [creatingScopeItem, setCreatingScopeItem] = useState(false);
  const [exportingBackup, setExportingBackup] = useState(false);
  const [regenBusy, setRegenBusy] = useState(false);
  const [resetTotpBusy, setResetTotpBusy] = useState(false);
  const [purgeBusy, setPurgeBusy] = useState(false);
  const [deleteAccBusy, setDeleteAccBusy] = useState(false);
  const [denyMsg, setDenyMsg] = useState("");
  const [approveSshHosts, setApproveSshHosts] = useState<SshHost[]>([]);
  const [sshHostsLoadErr, setSshHostsLoadErr] = useState("");
  const [selectedSshHostId, setSelectedSshHostId] = useState("");
  const [selectedSshUser, setSelectedSshUser] = useState("");
  const [enrollSlug, setEnrollSlug] = useState("");
  const [enrollHostname, setEnrollHostname] = useState("");
  const [enrollPort, setEnrollPort] = useState("22");
  const [enrollAllowedUsers, setEnrollAllowedUsers] = useState("");
  // Keep the "requests waiting" count fresh anywhere in the dashboard.
  useEffect(() => {
    if (!status?.authenticated) return;
    let stopped = false;
    const check = () => {
      if (document.visibilityState !== "visible") return;
      api<{ approvals: unknown[] }>("/api/approvals?state=pending")
        .then((res) => { if (!stopped) setPendingApprovals(res.approvals.length); })
        .catch(() => undefined);
    };
    check();
    const timer = window.setInterval(check, 10_000);
    return () => { stopped = true; window.clearInterval(timer); };
  }, [status?.authenticated]);

  function navigateTo(path: string, view: PublicView) {
    if (`${window.location.pathname}${window.location.search}` !== path) {
      window.history.pushState({}, "", path);
    }
    setPublicView(view);
    window.scrollTo(0, 0);
  }

  // Setup & Login state
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [loginStep, setLoginStep] = useState<1 | 2>(1);
  const [totpCode, setTotpCode] = useState("");
  const [useRecoveryLogin, setUseRecoveryLogin] = useState(false);
  const [setupInfo, setSetupInfo] = useState<{
    totp_secret: string;
    otpauth_uri: string;
    recovery_codes: string[];
  } | null>(null);
  const [pendingEmailVerif, setPendingEmailVerif] = useState(false);
  const [agreedToTerms, setAgreedToTerms] = useState(false);
  const [inviteCode, setInviteCode] = useState(takeInviteCode);
  const [inviteCheck, setInviteCheck] = useState<"unknown" | "valid" | "invalid">("unknown");
  const [signUpState, setSignUpState] = useState<Registration["state"] | null>(null);
  const [codeInServerLog, setCodeInServerLog] = useState(false);
  const [registration, setRegistration] = useState<Registration | null>(null);
  const [rememberMe, setRememberMe] = useState(false);
  const [emailVerifCode, setEmailVerifCode] = useState("");

  // Vault state
  const [catalogue, setCatalogue] = useState<ServiceDef[]>([]);
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [envs, setEnvs] = useState<EnvRow[]>([]);
  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [signingKeys, setSigningKeys] = useState<SigningKeyItem[]>([]);
  const itemDraftRef = useRef(false);
  const deviceReads = useRef(0);
  const [pairing, setPairing] = useState<{ id: string; expires_at: number } | null>(null);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [githubScopes, setGitHubScopes] = useState<GitHubScopePreference[]>([]);
  const [savedGitHubScopes, setSavedGitHubScopes] = useState<GitHubScopePreference[]>([]);
  const [githubIncludeAll, setGitHubIncludeAll] = useState(true);
  const [savedGitHubIncludeAll, setSavedGitHubIncludeAll] = useState(true);
  const [savingGitHubScopes, setSavingGitHubScopes] = useState(false);
  const githubScopesDirty = useMemo(() => {
    if (githubIncludeAll !== savedGitHubIncludeAll) return true;
    if (githubScopes.length !== savedGitHubScopes.length) return true;
    return githubScopes.some((s, i) => {
      const prev = savedGitHubScopes[i];
      return !prev || prev.key !== s.key || prev.included !== s.included || Boolean(prev.overridden) !== Boolean(s.overridden);
    });
  }, [githubIncludeAll, savedGitHubIncludeAll, githubScopes, savedGitHubScopes]);
  const [auditPageSize, setAuditPageSize] = useState<25 | 50 | 150 | 200>(25);
  const [mobileAuditLimit, setMobileAuditLimit] = useState(200);
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(null);
  const [pullDistance, setPullDistance] = useState(0);
  const [pullRefreshing, setPullRefreshing] = useState(false);
  const pullStartY = useRef<number | null>(null);
  const [auditPage, setAuditPage] = useState(1);
  const [sidebarWidth, setSidebarWidth] = useState(() => {
    const saved = Number(localStorage.getItem("nooops-scope-sidebar-width"));
    return Number.isFinite(saved) && saved > 0
      ? Math.max(MIN_SCOPE_SIDEBAR_WIDTH, Math.min(MAX_SCOPE_SIDEBAR_WIDTH, saved))
      : 260;
  });
  const [selectedOrgId, setSelectedOrgId] = useState<string>(savedWorkspace.orgId ?? "");
  const [selectedRepoId, setSelectedRepoId] = useState<string | null>(savedWorkspace.repoId ?? null);
  const [selectedEnvId, setSelectedEnvId] = useState<string | null>(savedWorkspace.envId ?? null);
  const [openOrgIds, setOpenOrgIds] = useState<string[]>(savedWorkspace.openOrgs ?? []);
  const [foldersClosed, setFoldersClosed] = useState(false);
  const [hideEmptyRepos, setHideEmptyRepos] = useState(false);
  const [hideDotGithub, setHideDotGithub] = useState(() => {
    try { return localStorage.getItem("nooops.hideDotGithub") === "1"; }
    catch { return false; }
  });
  const [hiddenRepoIds, setHiddenRepoIds] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("nooops.hiddenRepoIds");
      const parsed = raw ? (JSON.parse(raw) as unknown) : [];
      return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === "string") : [];
    } catch { return []; }
  });
  const [showHiddenRepos, setShowHiddenRepos] = useState(false);
  useEffect(() => {
    try { localStorage.setItem("nooops.hideDotGithub", hideDotGithub ? "1" : "0"); } catch {}
  }, [hideDotGithub]);
  useEffect(() => {
    try { localStorage.setItem("nooops.hiddenRepoIds", JSON.stringify(hiddenRepoIds)); } catch {}
  }, [hiddenRepoIds]);
  const [orgFilter, setOrgFilter] = useState("");
  const [passkeyFormOpen, setPasskeyFormOpen] = useState(false);
  const [passkeyOffer, setPasskeyOffer] = useState(false);
  const [showBanner, setShowBanner] = useState(() => {
    try { return sessionStorage.getItem("nooops-vault-tip-dismissed") !== "1"; }
    catch { return true; }
  });
  const [addingRepoOrgId, setAddingRepoOrgId] = useState<string | null>(null);
  const [addingEnvRepoId, setAddingEnvRepoId] = useState<string | null>(null);
  const [newScopeName, setNewScopeName] = useState("");
  const [confirmPurgeAll, setConfirmPurgeAll] = useState(false);
  const [accountCreatedAt, setAccountCreatedAt] = useState<number | null>(null);
  const [calmBg, setCalmBg] = useState(() => {
    try { return localStorage.getItem("nooops-calm-bg") === "1"; } catch { return false; }
  });
  const [unitSystem, setUnitSystem] = useState<UnitSystem>(savedUnitSystem);
  const [changePwOpen, setChangePwOpen] = useState(false);
  const [currPw, setCurrPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [changePwTotp, setChangePwTotp] = useState("");
  const [savingPw, setSavingPw] = useState(false);
  const [confirmSignOutAll, setConfirmSignOutAll] = useState(false);
  const [confirmDeleteServiceId, setConfirmDeleteServiceId] = useState<string | null>(null);
  const [deletingServiceId, setDeletingServiceId] = useState<string | null>(null);
  const [creatingCustomService, setCreatingCustomService] = useState(false);
  const [editingCustomServiceId, setEditingCustomServiceId] = useState<string | null>(null);
  const [changeEmailOpen, setChangeEmailOpen] = useState(false);
  const [newEmailInput, setNewEmailInput] = useState("");
  const [changeEmailPass, setChangeEmailPass] = useState("");
  const [changeEmailTotp, setChangeEmailTotp] = useState("");
  const [savingEmail, setSavingEmail] = useState(false);
  const [pendingEmailConfirmEndpoint, setPendingEmailConfirmEndpoint] = useState<string | null>(null);
  const [changeEmailVerifyCode, setChangeEmailVerifyCode] = useState("");
  const [recoveryEmail, setRecoveryEmail] = useState<string | null>(null);
  const [recoveryEmailOpen, setRecoveryEmailOpen] = useState(false);
  const [recoveryEmailInput, setRecoveryEmailInput] = useState("");
  const [recoveryEmailPass, setRecoveryEmailPass] = useState("");
  const [recoveryEmailTotp, setRecoveryEmailTotp] = useState("");
  const [savingRecoveryEmail, setSavingRecoveryEmail] = useState(false);
  const [pendingRecoveryConfirmEndpoint, setPendingRecoveryConfirmEndpoint] = useState<string | null>(null);
  const [recoveryEmailVerifyCode, setRecoveryEmailVerifyCode] = useState("");
  const [inspectDevice, setInspectDevice] = useState<DeviceRow | null>(null);
  const [editDevName, setEditDevName] = useState("");
  const [editDevScopes, setEditDevScopes] = useState<string[]>([]);
  const [editDevTtl, setEditDevTtl] = useState<number | null | "keep">("keep");
  const [editDevMaxCalls, setEditDevMaxCalls] = useState<number | null | "keep">("keep");
  const [editDevPolicyPreset, setEditDevPolicyPreset] = useState<DevicePolicyPreset>("full");
  const [editDevDailyLimit, setEditDevDailyLimit] = useState<number | null | "keep">("keep");
  const [editRepoOnly, setEditRepoOnly] = useState(false);
  const [editDevDailySpendUsd, setEditDevDailySpendUsd] = useState("");
  const [editDevSpendTotp, setEditDevSpendTotp] = useState("");
  const [editDevAllowedServices, setEditDevAllowedServices] = useState("");
  const [editDevResetCalls, setEditDevResetCalls] = useState(false);
  const [editDevSaving, setEditDevSaving] = useState(false);
  const [trapTokens, setTrapTokens] = useState<TrapTokenRow[]>([]);
  const [trapLoading, setTrapLoading] = useState(false);
  const [trapLabel, setTrapLabel] = useState("");
  const [trapBusy, setTrapBusy] = useState(false);
  const [trapError, setTrapError] = useState("");
  const [createdTrap, setCreatedTrap] = useState<{ token: string; trap_url: string; label: string } | null>(null);
  const [scopeFilter, setScopeFilter] = useState("");
  const [highlightSecretId, setHighlightSecretId] = useState<string | null>(null);
  const [draggingSecretId, setDraggingSecretId] = useState<string | null>(null);
  const [dragOverRepoId, setDragOverRepoId] = useState<string | null>(null);
  const [dragOverOrgId, setDragOverOrgId] = useState<string | null>(null);
  const [dragExpandedOrgId, setDragExpandedOrgId] = useState<string | null>(null);
  const [updatingDraggedSecretId, setUpdatingDraggedSecretId] = useState<string | null>(null);
  const [pendingDragDrop, setPendingDragDrop] = useState<{
    description: string;
    secret: SecretMeta;
    repoId: string | null;
    selectedRepoIds: string[];
    visibility: "selected" | "all";
    selectedOrgIds: string[];
    successMessage: string;
    previousScope: { repoId: string | null; repoIds: string[]; orgIds: string[]; visibility: "selected" | "all" };
    restoreMessage: string;
  } | null>(null);
  const [dragTotpCode, setDragTotpCode] = useState("");
  const [dragTotpErr, setDragTotpErr] = useState<string | null>(null);
  const [scopeToast, setScopeToast] = useState<{ message: string; undo?: () => Promise<void> } | null>(null);
  useEffect(() => {
    if (!scopeToast) return;
    const timer = window.setTimeout(() => setScopeToast(null), 7000);
    return () => window.clearTimeout(timer);
  }, [scopeToast]);

  useEffect(() => {
    if (!status?.authenticated) return;
    localStorage.setItem("nooops-workspace", JSON.stringify({
      tab, securitySection, orgId: selectedOrgId, repoId: selectedRepoId, envId: selectedEnvId, openOrgs: openOrgIds,
    }));
  }, [status?.authenticated, tab, securitySection, selectedOrgId, selectedRepoId, selectedEnvId, openOrgIds]);

  // Modals
  const [revealTarget, setRevealTarget] = useState<SecretMeta | null>(null);
  const [revealTotp, setRevealTotp] = useState("");
  const [revealedValue, setRevealedValue] = useState<string | null>(null);
  const [revealExpiresAt, setRevealExpiresAt] = useState<number | null>(null);
  const [revealSecondsLeft, setRevealSecondsLeft] = useState(0);
  const revealedValueRef = useRef<string | null>(null);
  revealedValueRef.current = revealedValue;
  const revealedKeyInSessionRef = useRef(false);
  const [deleteSecretId, setDeleteSecretId] = useState<string | null>(null);
  const [deleteTotp, setDeleteTotp] = useState("");
  const [deletingSecret, setDeletingSecret] = useState(false);
  const [clearingWarningId, setClearingWarningId] = useState<string | null>(null);

  const [addOpen, setAddOpen] = useState(false);
  const [addKind, setAddKind] = useState<"key" | "signing" | ItemKind>("key");
  const [savingSecret, setSavingSecret] = useState(false);
  const addRowRef = useRef<HTMLDivElement>(null);
  // Every page and scope opens at its top. Settings and Access pages remount, so only the vault list needs a ref.
  const vaultScrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    vaultScrollRef.current?.scrollTo(0, 0);
    window.scrollTo(0, 0);
  }, [tab, securitySection, settingsSection, selectedOrgId, selectedRepoId, selectedEnvId]);
  const addDraft = useServiceDraft();
  const editDraft = useServiceDraft();
  const { newService, accessPreset, serviceMenu, setServiceFilter, setCustomIcon } = addDraft;
  const auditRowsMenu = useDisclosure();
  const [newValue, setNewValue] = useState("");
  const [secretSessionRequired, setSecretSessionRequired] = useState(false);
  const [newRate, setNewRate] = useState("");
  const [newNickname, setNewNickname] = useState("");
  const [newHighRisk, setNewHighRisk] = useState(false);
  const [newShareAcrossRepos, setNewShareAcrossRepos] = useState(false);
  const [newShareRepoIds, setNewShareRepoIds] = useState<string[]>([]);
  const [editingSecretId, setEditingSecretId] = useState<string | null>(null);
  const [editNickname, setEditNickname] = useState("");
  const [editRate, setEditRate] = useState("");
  const [editHighRisk, setEditHighRisk] = useState(false);
  const [replacementValue, setReplacementValue] = useState("");
  const [savingSecretEdit, setSavingSecretEdit] = useState(false);
  const [moveScopeOpen, setMoveScopeOpen] = useState(false);
  const [moveScopeOrgId, setMoveScopeOrgId] = useState("");
  const [moveScopeRepoId, setMoveScopeRepoId] = useState<string | null>(null);
  const [moveScopeEnvId, setMoveScopeEnvId] = useState<string | null>(null);
  const [moveScopeSelectedRepoIds, setMoveScopeSelectedRepoIds] = useState<string[]>([]);
  const [moveScopeSelectedOrgIds, setMoveScopeSelectedOrgIds] = useState<string[]>([]);
  const [moveScopeShareOpen, setMoveScopeShareOpen] = useState(false);
  const [moveScopeOrgVisibility, setMoveScopeOrgVisibility] = useState<"selected" | "all">("all");
  useEffect(() => { if (addOpen) { setAddKind("key"); setNewShareAcrossRepos(false); setNewShareRepoIds([]); addDraft.reset("", "full"); addRowRef.current?.scrollIntoView({ block: "nearest" }); addRowRef.current?.focus({ preventScroll: true }); } }, [addOpen]);

  const [ghSyncOpen, setGhSyncOpen] = useState(false);
  const [ghToken, setGhToken] = useState("");
  const [ghSyncTotp, setGhSyncTotp] = useState("");
  const [ghSyncing, setGhSyncing] = useState(false);
  const [ghSyncMsg, setGhSyncMsg] = useState("");
  const [confirmDisconnectGhId, setConfirmDisconnectGhId] = useState<string | null>(null);
  const [ghDisconnectTotp, setGhDisconnectTotp] = useState("");
  const [ghDisconnecting, setGhDisconnecting] = useState(false);
  useEffect(() => {
    if (!ghSyncMsg || ghSyncOpen) return;
    const timer = window.setTimeout(() => setGhSyncMsg(""), 6500);
    return () => window.clearTimeout(timer);
  }, [ghSyncMsg, ghSyncOpen]);
  const [ghStatus, setGhStatus] = useState<{
    oauth_configured: boolean; install_url?: string;
    connected: boolean;
    github_login: string | null;
    connections: Array<{ id: string; github_login: string; updated_at: number; legacy: boolean }>;
  }>({ oauth_configured: false, connected: false, github_login: null, connections: [] });
  const [guideOpen, setGuideOpen] = useState(false);
  const [mobileScopeOpen, setMobileScopeOpen] = useState(false);
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== "undefined" ? window.matchMedia("(min-width: 64rem)").matches : true,
  );

  // Phone /approve state
  const [pairCode, setPairCode] = useState(initialPairCode);
  const pairLeftRef = useRef<HTMLInputElement>(null);
  const pairRightRef = useRef<HTMLInputElement>(null);
  const [pendingReq, setPendingReq] = useState<{
    id: string;
    kind?: "device" | "ssh" | "ssh_host";
    user_code: string;
    confirmation_phrase: string;
    ip: string;
    user_agent: string;
    os?: string;
    ssh_host_hint?: string | null;
    ssh_hostname?: string | null;
    ssh_port?: number | null;
    ssh_allowed_users_json?: string | null;
    ssh_linux_user?: string | null;
    ssh_fingerprint?: string | null;
    ssh_device_name?: string | null;
    expires_at: number;
  } | null>(null);
  const [grantedScopes, setGrantedScopes] = useState<string[]>([]);
  const [ttlSeconds, setTtlSeconds] = useState<number | null>(2 * 3600);
  const [sshTtlSeconds, setSshTtlSeconds] = useState<number | null>(86400);
  const [approveMaxCalls, setApproveMaxCalls] = useState<number | null>(null);
  const [approvePolicyPreset, setApprovePolicyPreset] = useState<DevicePolicyPreset>("developer");
  const [approveRepoOnly, setApproveRepoOnly] = useState(false);
  const [approveSpendUsd, setApproveSpendUsd] = useState("");
  const [approveDailyLimit, setApproveDailyLimit] = useState<number | null>(null);
  const [requestedSigner, setRequestedSigner] = useState<string | null>(null);
  const [approveAllowedServices, setApproveAllowedServices] = useState("");
  const [showAllScopesOpt, setShowAllScopesOpt] = useState(false);
  const [editTotp, setEditTotp] = useState("");
  const [confirmRevokeDeviceId, setConfirmRevokeDeviceId] = useState<string | null>(null);
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false);
  const [revokeAllTotp, setRevokeAllTotp] = useState("");
  const [revokingAllDevices, setRevokingAllDevices] = useState(false);
  const [totpSingleUse, setTotpSingleUse] = useState(false);
  const [scopeStepUpGraceSec, setScopeStepUpGraceSec] = useState(60);
  const [pendingGraceSec, setPendingGraceSec] = useState<number | null>(null);
  const [graceTotp, setGraceTotp] = useState("");
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadNotifCount, setUnreadNotifCount] = useState(0);
  const [notifOpen, setNotifOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement>(null);
  const addDraftActiveRef = useRef(false);
  const editDraftActiveRef = useRef(false);
  const [savingTotpPolicy, setSavingTotpPolicy] = useState(false);
  const [confirmDisableSingleUse, setConfirmDisableSingleUse] = useState(false);
  const [disableSingleUseTotp, setDisableSingleUseTotp] = useState("");
  const [approveTotp, setApproveTotp] = useState("");
  const [approvingDevice, setApprovingDevice] = useState(false);
  const [denyingDevice, setDenyingDevice] = useState(false);
  const approvingDeviceRef = useRef(false);
  const [approveMsg, setApproveMsg] = useState("");

  // Backup modal state
  const [backupPassMode, setBackupPassMode] = useState<BackupPassphraseMode>("words");
  const [backupPass, setBackupPass] = useState("");
  const [generatedBackupPass, setGeneratedBackupPass] = useState("");
  const backupPassAutoGenerated = useRef(false);
  const backupPassEval = useMemo(() => validateBackupPassphrase(backupPass), [backupPass]);
  const backupPassManuallyEdited = Boolean(generatedBackupPass && backupPass !== generatedBackupPass);
  const [backupTotp, setBackupTotp] = useState("");
  const [restoreFileName, setRestoreFileName] = useState("");
  const [restoreFileSize, setRestoreFileSize] = useState(0);
  const [restoreBundle, setRestoreBundle] = useState<unknown>(null);
  const restoreInputRef = useRef<HTMLInputElement | null>(null);
  const [restorePass, setRestorePass] = useState("");
  const [restorePassVisible, setRestorePassVisible] = useState(false);
  const [restoreUrls, setRestoreUrls] = useState<string[]>([]);
  const [restoreLegacy, setRestoreLegacy] = useState(false);
  const [restoreTotp, setRestoreTotp] = useState("");
  const [restoreBusy, setRestoreBusy] = useState(false);

  // Account recovery & privacy erasure state
  const [recoveryRemaining, setRecoveryRemaining] = useState<number | null>(null);
  const [regenPass, setRegenPass] = useState("");
  const [regenTotp, setRegenTotp] = useState("");
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [authenticatorOpen, setAuthenticatorOpen] = useState(false);
  const [recoveryCodesOpen, setRecoveryCodesOpen] = useState(false);
  const [resetTotpPass, setResetTotpPass] = useState("");
  const [resetTotpCode, setResetTotpCode] = useState("");
  const [resetTotpUseRecovery, setResetTotpUseRecovery] = useState(false);
  const [resetTotpInfo, setResetTotpInfo] = useState<{
    totp_secret: string;
    otpauth_uri: string;
  } | null>(null);
  const [resetTotpConfirm, setResetTotpConfirm] = useState("");
  const [purgeTotp, setPurgeTotp] = useState("");
  const [deleteAccPass, setDeleteAccPass] = useState("");
  const [deleteAccCode, setDeleteAccCode] = useState("");
  const [deleteAccUseRecovery, setDeleteAccUseRecovery] = useState(false);
  const [deleteAccConfirm, setDeleteAccConfirm] = useState("");
  const [privacyMsg, setPrivacyMsg] = useState("");
  const [forgotMode, setForgotMode] = useState<"code" | "email">("code");
  const [forgotCode, setForgotCode] = useState("");
  const [forgotUseRecovery, setForgotUseRecovery] = useState(false);
  const [forgotNewPass, setForgotNewPass] = useState("");
  const [forgotMsg, setForgotMsg] = useState("");
  const [resetToken] = useState<string>(() => {
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
    const searchParams = new URLSearchParams(window.location.search);
    const token = hashParams.get("token") || searchParams.get("token") || "";
    const hadHashToken = hashParams.has("token");
    const hadSearchToken = searchParams.has("token");
    if (hadHashToken || hadSearchToken) {
      hashParams.delete("token");
      searchParams.delete("token");
      const nextSearch = searchParams.toString();
      const nextHash = hashParams.toString();
      window.history.replaceState(
        window.history.state,
        "",
        `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${nextHash ? `#${nextHash}` : ""}`,
      );
    }
    return token;
  });

  const auditPageCount = Math.max(1, Math.ceil(audit.length / auditPageSize));
  const currentAuditPage = Math.min(auditPage, auditPageCount);
  const visibleAudit = audit.slice((currentAuditPage - 1) * auditPageSize, currentAuditPage * auditPageSize);
  const mobileAudit = audit.slice(0, mobileAuditLimit);

  useEffect(() => {
    if (status?.authenticated && !backupPassAutoGenerated.current) {
      const gen = generateBackupPassphrase("words");
      setBackupPass(gen);
      setGeneratedBackupPass(gen);
      backupPassAutoGenerated.current = true;
    }
  }, [status?.authenticated]);

  useEffect(() => {
    try { localStorage.setItem("nooops-scope-sidebar-width", String(sidebarWidth)); }
    catch { /* Sidebar still works if storage is unavailable. */ }
  }, [sidebarWidth]);

  useEffect(() => {
    const longest = Math.max(0, ...orgs.map((org) => org.slug.length), ...repos.map((repo) => repo.name.length));
    const fitWidth = Math.max(260, Math.min(MAX_SCOPE_SIDEBAR_WIDTH, Math.ceil(longest * 7.2 + 84)));
    setSidebarWidth((current) => Math.max(current, fitWidth));
  }, [orgs, repos]);

  useEffect(() => {
    setAuditPage((page) => Math.min(page, Math.max(1, Math.ceil(audit.length / auditPageSize))));
  }, [audit.length, auditPageSize]);

  useEffect(() => {
    const desktop = window.matchMedia("(min-width: 64rem)");
    setIsDesktop(desktop.matches);
    const closeMobilePanels = () => {
      setIsDesktop(desktop.matches);
      if (desktop.matches) {
        setMobileScopeOpen(false);
      }
    };
    desktop.addEventListener("change", closeMobilePanels);
    return () => {
      desktop.removeEventListener("change", closeMobilePanels);
    };
  }, []);

  useEffect(() => {
    const dashboardTitles = {
      vault: "Vault",
      security: "Access",
      settings: "Settings",
    };
    const publicTitles: Record<PublicView, string> = {
      login: loginStep === 1 ? "Sign in" : "Verify sign-in",
      register: setupInfo ? "Set up authenticator" : pendingEmailVerif ? "Verify email" : "Create account",
      forgot: "Forgot password",
      reset: "Reset password",
    };
    const title = status?.authenticated ? dashboardTitles[tab] : publicTitles[publicView];
    document.title = `${title} | NoOops`;
  }, [publicView, tab, status?.authenticated, loginStep, setupInfo, pendingEmailVerif]);

  function clearClipboardBestEffort() {
    try {
      void navigator.clipboard?.writeText?.("").catch(() => undefined);
    } catch {
      // Clipboard API may be unavailable or denied when document is unfocused.
    }
  }

  function hideRevealedKey(clearClipboard = false) {
    setRevealedValue(null);
    setRevealExpiresAt(null);
    setRevealSecondsLeft(0);
    if (clearClipboard) {
      clearClipboardBestEffort();
    }
  }

  async function refreshNotifications() {
    const generation = sessionGeneration.current;
    try {
      const notifRes = await api<{ notifications: NotificationItem[]; unread_count: number }>("/api/notifications", { cache: "no-store" });
      if (generation !== sessionGeneration.current) return;
      setNotifications(notifRes.notifications);
      setUnreadNotifCount(notifRes.unread_count);
    } catch {
      // Ignore transient background refresh errors.
    }
  }

  async function refreshStatus() {
    const generation = sessionGeneration.current;
    try {
      const s = await api<AuthStatus>("/api/auth/status", { cache: "no-store" });
      if (generation !== sessionGeneration.current) return;
      if (!s.authenticated) {
        if (wasAuthenticatedRef.current) {
          if (addDraftActiveRef.current || editDraftActiveRef.current || itemDraftRef.current) {
            setSecretSessionRequired(true);
            setCsrfToken("");
            return;
          }
          clearVaultSession();
          setSessionExpiredBanner(true);
        } else {
          setCsrfToken("");
          setStatus({ authenticated: false });
        }
        return;
      }
      wasAuthenticatedRef.current = true;
      setSessionExpiredBanner(false);
      setSecretSessionRequired(false);
      if (s.csrfToken) setCsrfToken(s.csrfToken);
      setStatus(s);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to reach NoOops");
    }
  }

  function clearVaultSession() {
    sessionGeneration.current += 1;
    wasAuthenticatedRef.current = false;
    if (revealedKeyInSessionRef.current || revealedValueRef.current) {
      clearClipboardBestEffort();
      revealedKeyInSessionRef.current = false;
    }
    setCsrfToken("");
    setStatus({ authenticated: false });
    setRegistration(null);
    setUsername("");
    setPassword("");
    setTotpCode("");
    setUseRecoveryLogin(false);
    setSetupInfo(null);
    setPendingEmailVerif(false);
    setEmailVerifCode("");
    setRevealedValue(null);
    setRevealTarget(null);
    setRevealTotp("");
    setRevealExpiresAt(null);
    setRevealSecondsLeft(0);
    setSecrets([]);
    setItems([]);
    setSigningKeys([]);
    setOrgs([]);
    setRepos([]);
    setEnvs([]);
    setDevices([]);
    setPairing(null);
    setApproveMsg("");
    setAudit([]);
    setCatalogue([]);
    setGitHubScopes([]);
    setSavedGitHubScopes([]);
    setGitHubIncludeAll(true);
    setSavedGitHubIncludeAll(true);
    setNotifications([]);
    setUnreadNotifCount(0);
    setNotifOpen(false);
    setHiddenRepoIds([]);
    setInitialLoaded(false);
    setSshHostCount(0);
    setDenyMsg("");
    setGhStatus({ oauth_configured: false, connected: false, github_login: null, connections: [] });
    setGhToken("");
    setNewValue("");
    setReplacementValue("");
    setEditTotp("");
    setDeleteSecretId(null);
    setDeleteTotp("");
    setBackupPass("");
    backupPassAutoGenerated.current = false;
    setBackupTotp("");
    setRestoreFileName("");
    setRestoreFileSize(0);
    setRestoreBundle(null);
    setRestorePass("");
    setRestoreTotp("");
    setRestoreLegacy(false);
    setRestoreUrls([]);
    setCurrPw("");
    setNewPw("");
    setChangePwTotp("");
    setChangePwOpen(false);
    setChangeEmailOpen(false);
    setNewEmailInput("");
    setChangeEmailPass("");
    setChangeEmailTotp("");
    setInspectDevice(null);
    setEditDevSpendTotp("");
    setTrapTokens([]);
    setTrapLabel("");
    setCreatedTrap(null);
    setPendingReq(null);
    setApproveTotp("");
    setRegenPass("");
    setRegenTotp("");
    setNewRecoveryCodes(null);
    setResetTotpPass("");
    setResetTotpCode("");
    setResetTotpUseRecovery(false);
    setResetTotpInfo(null);
    setResetTotpConfirm("");
    setPurgeTotp("");
    setDeleteAccPass("");
    setDeleteAccCode("");
    setDeleteAccConfirm("");
    setForgotCode("");
    setForgotNewPass("");
    setAddOpen(false);
    setEditingSecretId(null);
    setSecretSessionRequired(false);
    setSelectedOrgId("");
    setSelectedRepoId(null);
    setSelectedEnvId(null);
    setOpenOrgIds([]);
    try {
      localStorage.removeItem("nooops-workspace");
    } catch {
      // Ignore storage errors in restricted environments.
    }
  }

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === "nooops.session.logout") clearVaultSession();
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  useEffect(() => {
    addDraftActiveRef.current = addOpen && Boolean(newValue.trim() || newNickname.trim() || newService);
    editDraftActiveRef.current = Boolean(editingSecretId && (replacementValue.trim() || editTotp.trim()));
  }, [addOpen, newValue, newNickname, newService, editingSecretId, replacementValue, editTotp]);

  useEffect(() => {
    if (!notifOpen) return;
    const onDown = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setNotifOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setNotifOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [notifOpen]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const t = window.setTimeout(() => setResendCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearTimeout(t);
  }, [resendCooldown]);

  useEffect(() => {
    if (!status?.authenticated) return;
    const checkSession = () => {
      if (document.visibilityState === "visible") {
        void refreshStatus();
        void refreshNotifications();
      }
    };
    window.addEventListener("focus", checkSession);
    document.addEventListener("visibilitychange", checkSession);
    const timer = window.setInterval(checkSession, 60_000);
    return () => {
      window.removeEventListener("focus", checkSession);
      document.removeEventListener("visibilitychange", checkSession);
      window.clearInterval(timer);
    };
  }, [status?.authenticated]);

  async function loadAll() {
    const generation = sessionGeneration.current;
    const deviceRead = ++deviceReads.current;
    const [catRes, treeRes, secRes, itemRes, signingRes, devRes, audRes, accSecRes, ghRes, registrationRes, ghScopeRes, notifRes] = await Promise.all([
      api<{ services: ServiceDef[] }>("/api/catalogue"),
      api<{ orgs: Org[]; repos: Repo[]; environments: EnvRow[] }>("/api/tree"),
      api<{ secrets: SecretMeta[] }>("/api/secrets"),
      api<{ items: VaultItem[] }>("/api/items"),
      api<{ signing_keys: SigningKeyItem[] }>("/api/signing-keys").catch(() => ({ signing_keys: [] as SigningKeyItem[] })),
      api<{ devices: DeviceRow[] }>("/api/devices"),
      api<{ entries: AuditRow[] }>("/api/audit?limit=200"),
      api<{ recovery_codes_remaining: number; recovery_email: string | null; totp_single_use?: boolean; scope_step_up_grace_sec?: number; created_at?: number }>(
        "/api/account/security",
      ).catch(() => ({
        recovery_codes_remaining: 0,
        recovery_email: null,
        totp_single_use: false,
        scope_step_up_grace_sec: 60,
        created_at: 0,
      })),
      api<{ oauth_configured: boolean; install_url?: string; connected: boolean; github_login: string | null; connections: Array<{ id: string; github_login: string; updated_at: number; legacy: boolean }> }>(
        "/api/github/status",
      ).catch(() => ({
        oauth_configured: false,
        connected: false,
        github_login: null,
        connections: [],
      })),
      api<Registration>("/api/registration").catch(() => null),
      api<{ include_all: boolean; scopes: GitHubScopePreference[] }>("/api/github/scopes").catch(() => ({ include_all: true, scopes: [] as GitHubScopePreference[] })),
      api<{ notifications: NotificationItem[]; unread_count: number }>("/api/notifications").catch(() => ({
        notifications: [],
        unread_count: 0,
      })),
    ]);
    if (generation !== sessionGeneration.current) return;
    setGhStatus(ghRes);
    if (registrationRes) setRegistration(registrationRes);
    setGitHubScopes(ghScopeRes.scopes);
    setSavedGitHubScopes(ghScopeRes.scopes);
    setGitHubIncludeAll(ghScopeRes.include_all);
    setSavedGitHubIncludeAll(ghScopeRes.include_all);
    setRecoveryRemaining(accSecRes.recovery_codes_remaining);
    setRecoveryEmail(accSecRes.recovery_email ?? null);
    setTotpSingleUse(Boolean(accSecRes.totp_single_use));
    setScopeStepUpGraceSec(typeof accSecRes.scope_step_up_grace_sec === "number" ? accSecRes.scope_step_up_grace_sec : 60);
    setNotifications(notifRes.notifications);
    setUnreadNotifCount(notifRes.unread_count);
    setAccountCreatedAt(accSecRes.created_at ?? null);
    setCatalogue(catRes.services);
    setOrgs(treeRes.orgs);
    setRepos(treeRes.repos);
    setEnvs(treeRes.environments);
    setSecrets(secRes.secrets);
    setItems(itemRes.items);
    setSigningKeys(signingRes.signing_keys);
    if (deviceRead === deviceReads.current) setDevices(devRes.devices);
    setAudit(audRes.entries);
    setInitialLoaded(true);
    const savedOrgStillExists = treeRes.orgs.some((org) => org.id === selectedOrgId);
    const workspaceOrgId = savedOrgStillExists ? selectedOrgId : (treeRes.orgs[0]?.id ?? "");
    if (!savedOrgStillExists && workspaceOrgId) setSelectedOrgId(workspaceOrgId);
    const workspaceRepoId = treeRes.repos.some((repo) => repo.id === selectedRepoId && repo.org_id === workspaceOrgId)
      ? selectedRepoId : null;
    if (workspaceRepoId !== selectedRepoId) setSelectedRepoId(workspaceRepoId);
    const envIsValid = treeRes.environments.some((env) => env.id === selectedEnvId && env.repo_id === workspaceRepoId);
    if (!envIsValid && selectedEnvId) setSelectedEnvId(null);
    setOpenOrgIds((current) => {
      const valid = current.filter((id) => treeRes.orgs.some((org) => org.id === id));
      if (valid.length) return valid;
      return workspaceOrgId ? [workspaceOrgId] : [];
    });
  }

  useEffect(() => {
    void refreshStatus();
    const qs = new URLSearchParams(window.location.search);
    if (qs.get("github") === "connected") {
      const orgsAdded = qs.get("orgs_added") ?? "0";
      const reposAdded = qs.get("repos_added") ?? "0";
      setGhSyncMsg(`GitHub connected! Imported +${orgsAdded} orgs and +${reposAdded} repos.`);
      setGhSyncOpen(false);
      window.history.replaceState({}, "", window.location.pathname);
    } else if (qs.get("github_error")) {
      const code = (qs.get("github_error") ?? "").trim().toLowerCase();
      setErr(
        Object.prototype.hasOwnProperty.call(GITHUB_ERROR_MESSAGES, code)
          ? GITHUB_ERROR_MESSAGES[code]!
          : "GitHub connection failed. Please try again.",
      );
      window.history.replaceState({}, "", window.location.pathname);
    }
    const onPop = (e: PopStateEvent) => {
      setPublicView(viewFromPath(window.location.pathname));
      const st = e.state as { dashboard?: boolean; tab?: "vault" | "security" | "settings"; securitySection?: AccessSection; settingsSection?: SettingsSection } | null;
      if (st?.dashboard) {
        if (st.tab) setTab(st.tab);
        if (st.securitySection) setSecuritySection((st.securitySection as string) === "auth" ? "devices" : st.securitySection);
        if (st.settingsSection) setSettingsSection(st.settingsSection);
      }
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  function navigateDashboard(
    nextTab: "vault" | "security" | "settings",
    nextSec: AccessSection = securitySection,
    nextSet: SettingsSection = settingsSection,
  ) {
    setTab(nextTab);
    setSecuritySection(nextSec);
    setSettingsSection(nextSet);
    const cur = window.history.state as { dashboard?: boolean; tab?: string; securitySection?: string; settingsSection?: string } | null;
    if (cur?.dashboard && cur.tab === nextTab && cur.securitySection === nextSec && cur.settingsSection === nextSet) return;
    window.history.pushState(
      { dashboard: true, tab: nextTab, securitySection: nextSec, settingsSection: nextSet },
      "",
      window.location.pathname + window.location.search,
    );
  }

  const settingsPages = settingsGroups(registration?.invites ? "invites" : registration?.server ? "server" : null);
  const accessPages = accessGroups(pendingApprovals);

  function openAccess(id: AccessSection) {
    navigateDashboard("security", id, settingsSection);
  }

  function changeMovePrompt(value: number) {
    setGraceTotp("");
    if (value === scopeStepUpGraceSec) { setPendingGraceSec(null); return; }
    const asksLess = scopeStepUpGraceSec !== -1 && (value === -1 || value > scopeStepUpGraceSec);
    if (asksLess) setPendingGraceSec(value);
    else void saveCodeRules({ scope_step_up_grace_sec: value });
  }

  async function saveCodeRules(change: { scope_step_up_grace_sec?: number; totp_single_use?: boolean; totp_code?: string }) {
    setSavingTotpPolicy(true);
    setErr("");
    try {
      await api("/api/account/totp-policy", { method: "PATCH", body: JSON.stringify(change) });
      if (change.scope_step_up_grace_sec !== undefined) setScopeStepUpGraceSec(change.scope_step_up_grace_sec);
      if (change.totp_single_use !== undefined) setTotpSingleUse(change.totp_single_use);
      setPendingGraceSec(null);
      setConfirmDisableSingleUse(false);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not save this setting");
    } finally {
      setGraceTotp("");
      setDisableSingleUseTotp("");
      setSavingTotpPolicy(false);
    }
  }

  function openSettings(id: SettingsSection) {
    setPrivacyMsg("");
    toggleSignInForm(null);
    setConfirmSignOutAll(false);
    navigateDashboard("settings", securitySection, id);
  }

  /** Opens one sign-in form and closes the others. Nothing typed is kept. */
  function toggleSignInForm(which: "email" | "password" | "passkey" | "recovery" | "authenticator" | "codes" | null) {
    setChangeEmailOpen(which === "email" && !changeEmailOpen);
    setNewEmailInput(status?.username ?? "");
    setChangeEmailPass("");
    setChangeEmailTotp("");
    setPendingEmailConfirmEndpoint(null);
    setChangeEmailVerifyCode("");
    setPasskeyFormOpen(which === "passkey" && !passkeyFormOpen);
    setChangePwOpen(which === "password" && !changePwOpen);
    setCurrPw("");
    setNewPw("");
    setChangePwTotp("");
    setRecoveryEmailOpen(which === "recovery" && !recoveryEmailOpen);
    setRecoveryEmailInput(recoveryEmail ?? status?.username ?? "");
    setRecoveryEmailPass("");
    setRecoveryEmailTotp("");
    setPendingRecoveryConfirmEndpoint(null);
    setRecoveryEmailVerifyCode("");
    setAuthenticatorOpen(which === "authenticator" && !authenticatorOpen);
    setResetTotpInfo(null);
    setResetTotpPass("");
    setResetTotpCode("");
    setResetTotpUseRecovery(false);
    setResetTotpConfirm("");
    setRecoveryCodesOpen(which === "codes" && !recoveryCodesOpen);
    setRegenPass("");
    setRegenTotp("");
  }

  const dashboardActive = Boolean(status?.authenticated);
  const viewingDevices = dashboardActive && initialLoaded && tab === "security" && securitySection === "devices";

  useEffect(() => {
    if (!viewingDevices) return;
    const generation = sessionGeneration.current;
    let timer: number;
    let active = true;
    let fetching = false;

    async function refreshDevices() {
      if (!active || fetching || document.hidden) return;
      window.clearTimeout(timer);
      fetching = true;
      const read = ++deviceReads.current;
      try {
        // The CLI creates the device when it collects the approved grant on its next poll.
        const query = pairing ? `?pairing=${encodeURIComponent(pairing.id)}` : "";
        const result = await api<{ devices: DeviceRow[]; paired_device_id?: string }>(
          "/api/devices" + query, { cache: "no-store" },
        );
        if (!active || generation !== sessionGeneration.current || read !== deviceReads.current) return;
        setDevices(result.devices);
        if (pairing) {
          const added = result.devices.find(device => device.id === result.paired_device_id);
          if (added || Date.now() >= pairing.expires_at * 1000) {
            setPairing(null);
            setApproveMsg(added ? `${sanitizeSingleLineText(added.name)} connected.` : "Pairing expired. Start again on the device.");
          }
        }
      } catch (error) {
        if (active && generation === sessionGeneration.current && error instanceof ApiError && error.status === 401) {
          clearVaultSession();
        }
      } finally {
        fetching = false;
        if (active) timer = window.setTimeout(refreshDevices, pairing ? 1000 : 5000);
      }
    }

    void refreshDevices();
    document.addEventListener("visibilitychange", refreshDevices);
    return () => {
      active = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", refreshDevices);
    };
  }, [viewingDevices, pairing]);

  useEffect(() => {
    if (dashboardActive) {
      if (!(window.history.state as { dashboard?: boolean } | null)?.dashboard) {
        window.history.replaceState(
          { dashboard: true, tab, securitySection, settingsSection },
          "",
          window.location.pathname + window.location.search,
        );
      }
      void loadAll().catch((error: unknown) => {
        if (error instanceof ApiError && error.status === 401) clearVaultSession();
        else setErr(error instanceof Error ? error.message : "Could not load the vault");
      });
    }
  }, [dashboardActive]);

  useEffect(() => {
    if (!revealedValue || revealExpiresAt === null) {
      setRevealSecondsLeft(0);
      return;
    }
    const updateRemaining = () => {
      const left = Math.max(0, Math.ceil((revealExpiresAt - Date.now()) / 1000));
      if (left <= 0) {
        hideRevealedKey(true);
      } else {
        setRevealSecondsLeft(left);
      }
    };
    updateRemaining();
    const id = window.setInterval(updateRemaining, 250);
    return () => window.clearInterval(id);
  }, [revealedValue, revealExpiresAt]);

  useEffect(() => {
    if (!revealedValue) return;
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        hideRevealedKey(true);
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, [revealedValue]);

  useEffect(() => {
    if (revealedValueRef.current) {
      hideRevealedKey(true);
      setRevealTarget(null);
      setRevealTotp("");
    }
  }, [tab]);

  const catalogueMap = useMemo(
    () => new Map(catalogue.map((s) => [s.id, s])),
    [catalogue],
  );
  const customServices = useMemo(
    () => catalogue.filter((s) => Boolean(s.custom)),
    [catalogue],
  );
  const secretCountByService = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of secrets) {
      counts.set(s.service, (counts.get(s.service) ?? 0) + 1);
    }
    return counts;
  }, [secrets]);

  async function handleDeleteCustomService(svc: ServiceDef) {
    setDeletingServiceId(svc.id);
    setErr("");
    setPrivacyMsg("");
    try {
      await api(`/api/services/${encodeURIComponent(svc.id)}`, { method: "DELETE" });
      setCatalogue((prev) => prev.filter((item) => item.id !== svc.id));
      if (addDraft.newService === svc.id) addDraft.reset("", "full");
      if (editDraft.newService === svc.id) editDraft.setNewService("");
      setConfirmDeleteServiceId(null);
      setPrivacyMsg(`Deleted custom service "${svc.name}".`);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not delete custom service");
    } finally {
      setDeletingServiceId(null);
    }
  }

  const visibleSecrets = useMemo(
    () =>
      secrets.filter((s) => {
        const assignedRepos = (() => { try { return JSON.parse(s.selected_repo_ids_json || "[]") as string[]; } catch { return []; } })();
        const assignedOrgs = selectedOrgsForSecret(s);
        const repoVisible = selectedRepoId && (s.repo_id === selectedRepoId || (!s.repo_id && ((s.org_id === selectedOrgId && s.org_visibility === "all") || assignedOrgs.includes(selectedOrgId ?? "") || assignedRepos.includes(selectedRepoId))));
        if (selectedRepoId && !repoVisible) return false;
        const hasExplicitTargets = !s.repo_id && s.org_visibility === "selected" && (assignedRepos.length > 0 || assignedOrgs.length > 0);
        const belongsToSelectedOrg =
          assignedOrgs.includes(selectedOrgId ?? "") ||
          assignedRepos.some((repoId) => repos.some((repo) => repo.id === repoId && repo.org_id === selectedOrgId)) ||
          (!hasExplicitTargets && s.org_id === selectedOrgId);
        if (!selectedRepoId && selectedOrgId && !belongsToSelectedOrg) return false;
        if (selectedRepoId && selectedOrgId && s.org_id !== selectedOrgId && !assignedOrgs.includes(selectedOrgId) && !assignedRepos.includes(selectedRepoId)) return false;
        if (selectedEnvId && s.env_id && s.env_id !== selectedEnvId) return false;
        if (selectedEnvId && s.repo_id && s.repo_id !== selectedRepoId) return false;
        const visibleOrgId = selectedRepoId ? repos.find((repo) => repo.id === selectedRepoId)?.org_id : selectedOrgId ?? s.org_id;
        const owner = (orgs.find((org) => org.id === visibleOrgId)?.display_name || orgs.find((org) => org.id === visibleOrgId)?.slug || s.org_slug).toLowerCase();
        const accountIncluded = savedGitHubScopes.find((scope) => scope.key === `org:${owner}`)?.included ?? true;
        const repoRecords = selectedRepoId
          ? repos.filter((repo) => repo.id === selectedRepoId)
          : selectedOrgId && s.org_id !== selectedOrgId
            ? repos.filter((repo) => repo.org_id === selectedOrgId && (assignedOrgs.includes(selectedOrgId) || assignedRepos.includes(repo.id)))
            : s.repo_id ? repos.filter((repo) => repo.id === s.repo_id) : [];
        const repoIncluded = repoRecords.length
          ? repoRecords.some((repo) => savedGitHubScopes.find((scope) => scope.key === `repo:${owner}/${repo.name.toLowerCase()}`)?.included ?? accountIncluded)
          : accountIncluded;
        if (!repoIncluded) return false;
        return true;
      }),
    [secrets, selectedOrgId, selectedRepoId, selectedEnvId, orgs, repos, savedGitHubScopes],
  );

  /** An account shows everything under it, a repository also its environments. */
  const visibleItems = items.filter((item) => selectedEnvId ? item.env_id === selectedEnvId : selectedRepoId ? item.repo_id === selectedRepoId : item.org_id === selectedOrgId);
  const visibleSigningKeys = signingKeys.filter((sk) => selectedEnvId ? sk.env_id === selectedEnvId : selectedRepoId ? sk.repo_id === selectedRepoId : sk.org_id === selectedOrgId);

  const activeDeviceCount = useMemo(
    () => devices.filter((d) => !d.revoked_at).length,
    [devices],
  );

  const signedOut = status !== null && !status.authenticated;
  useEffect(() => {
    if (!signedOut) return;
    // If this fails, the form stays available and the server still decides.
    api<{ state: Registration["state"] }>("/api/auth/registration").then((r) => setSignUpState(r.state)).catch(() => {});
  }, [signedOut]);

  useEffect(() => {
    if (!signedOut || signUpState !== "invite" || inviteCode.replace(/[^A-Za-z0-9]/g, "").length !== 16) {
      setInviteCheck("unknown");
      return;
    }
    let stale = false;
    api<{ valid: boolean }>("/api/auth/register/invite", { method: "POST", body: JSON.stringify({ code: inviteCode }) })
      .then((r) => { if (!stale) setInviteCheck(r.valid ? "valid" : "invalid"); })
      .catch(() => {});
    return () => { stale = true; };
  }, [signedOut, signUpState, inviteCode]);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    if (authBusy) return;
    setErr("");
    if (!agreedToTerms) {
      setErr("Please agree to the Terms of Service, EULA, and Privacy Policy.");
      return;
    }
    setAuthBusy(true);
    try {
      const res = await api<{ delivery?: string }>("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({ email: username, password, acceptedTerms: true, ...(signUpState === "invite" ? { invite: inviteCode } : {}) }),
      });
      setCodeInServerLog(res.delivery === "server_logs");
      setPendingEmailVerif(true);
    } catch (e) {
      if (e instanceof ApiError && e.pending) {
        // They started before and left: send a new code and carry on from there.
        setPendingEmailVerif(true);
        try {
          const res = await api<{ delivery?: string }>("/api/auth/register/resend-email", { method: "POST", body: JSON.stringify({ email: username }) });
          setCodeInServerLog(res.delivery === "server_logs");
        } catch (ex) {
          setErr(ex instanceof Error ? ex.message : "Could not send a new code");
        }
      } else {
        setErr(e instanceof Error ? e.message : "Registration failed");
      }
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleVerifyEmail(e: React.FormEvent) {
    e.preventDefault();
    if (authBusy) return;
    setErr("");
    setAuthBusy(true);
    try {
      const res = await api<{
        totp_secret: string;
        otpauth_uri: string;
        recovery_codes: string[];
      }>("/api/auth/register/verify-email", {
        method: "POST",
        body: JSON.stringify({ email: username, password, code: emailVerifCode }),
      });
      setPendingEmailVerif(false);
      setEmailVerifCode("");
      setSetupInfo(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Verification failed");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleResendVerification() {
    if (authBusy || resendCooldown > 0) return;
    setErr("");
    setResendMsg("");
    setAuthBusy(true);
    try {
      await api("/api/auth/register/resend-email", {
        method: "POST",
        body: JSON.stringify({ email: username }),
      });
      setResendMsg("A new verification code was sent.");
      setResendCooldown(30);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not resend code");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleConfirmRegister(e: React.FormEvent) {
    e.preventDefault();
    if (authBusy) return;
    setErr("");
    setAuthBusy(true);
    try {
      const res = await api<{ username: string; csrfToken: string }>("/api/auth/register/confirm", {
        method: "POST",
        body: JSON.stringify({ username, password, code: totpCode }),
      });
      setCsrfToken(res.csrfToken);
      setInviteCode("");
      try { sessionStorage.removeItem(INVITE_KEY); } catch {}
      setSetupInfo(null);
      setPassword("");
      setTotpCode("");
      await refreshStatus();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Invalid TOTP code");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (authBusy) return;
    setErr("");
    setAuthBusy(true);
    try {
      const res = await api<{ username: string; csrfToken: string }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          code: totpCode,
          use_recovery: useRecoveryLogin,
          remember: rememberMe,
        }),
      });
      setCsrfToken(res.csrfToken);
      setPassword("");
      setTotpCode("");
      setUseRecoveryLogin(false);
      await refreshStatus();
      await offerPasskeyOnce();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Login failed");
    } finally {
      setAuthBusy(false);
    }
  }

  /** After a password sign-in, one time per browser, when the account has no passkey yet. */
  async function offerPasskeyOnce() {
    try {
      if (!loginPasskeySupported() || localStorage.getItem("nooops-passkey-offered")) return;
      const { passkeys } = await api<{ passkeys: unknown[] }>("/api/account/passkeys");
      if (passkeys.length > 0) return;
      localStorage.setItem("nooops-passkey-offered", "1");
      setPasskeyOffer(true);
    } catch { /* Only a tip. Settings has the same button. */ }
  }

  async function handlePasskeyLogin() {
    if (authBusy) return;
    setErr("");
    setAuthBusy(true);
    try {
      const request = await api<{ challenge: string; rp_id: string }>("/api/auth/passkey/options", { method: "POST", body: "{}" });
      const answer = await askForLoginPasskey(request);
      const res = await api<{ csrfToken: string }>("/api/auth/passkey/login", { method: "POST", body: JSON.stringify({ ...answer, remember: rememberMe }) });
      setCsrfToken(res.csrfToken);
      setPassword("");
      setTotpCode("");
      await refreshStatus();
    } catch (ex) {
      setErr(loginPasskeyError(ex, "sign-in"));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleStartGitHubOAuth() {
    try {
      const res = await api<{ url: string }>("/api/github/oauth/start", { method: "POST" });
      window.location.assign(res.url);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not start GitHub connection");
    }
  }

  async function handleLogout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
      await clearCopiedClipboard();
      clearVaultSession();
      try {
        localStorage.setItem("nooops.session.logout", crypto.randomUUID());
      } catch {
        // Focus and visibility checks also detect logout when storage is unavailable.
      }
      window.location.replace("/login");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not lock this session");
    }
  }

  async function handleSyncGitHub(e?: React.FormEvent, connectionId?: string) {
    e?.preventDefault();
    const trimmedToken = ghToken.trim();
    if (trimmedToken && ghSyncTotp.length !== 6) {
      setErr("Enter your 6-digit authenticator code to sync with a personal access token.");
      return;
    }
    setErr("");
    setGhSyncMsg("");
    setGhSyncing(true);
    try {
      const res = await api<{
        ok: boolean;
        github_user: string;
        orgs_added: number;
        repos_added: number;
        total_repos: number;
        results?: Array<{ github_user: string; ok: boolean; error?: string }>;
      }>("/api/github/sync", {
        method: "POST",
        body: JSON.stringify(
          trimmedToken
            ? { token: trimmedToken, totp_code: ghSyncTotp }
            : connectionId
              ? { connection_id: connectionId }
              : {},
        ),
      });
      setGhToken("");
      setGhSyncTotp("");
      await loadAll();
      setGhSyncMsg(
        res.results
          ? `Synced ${res.results.filter((item) => item.ok).length}/${res.results.length} GitHub accounts: +${res.orgs_added} orgs, +${res.repos_added} repos (${res.total_repos} scanned).${res.results.some((item) => !item.ok) ? ` Some accounts failed: ${res.results.filter((item) => !item.ok).map((item) => `@${sanitizeSingleLineText(item.github_user)}: ${sanitizeSingleLineText(item.error ?? "failed")}`).join("; ")}` : ""}`
          : `Synced @${sanitizeSingleLineText(res.github_user)}: +${res.orgs_added} orgs, +${res.repos_added} repos (${res.total_repos} scanned).`,
      );
      setGhSyncOpen(false);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "GitHub sync failed");
    } finally {
      setGhSyncing(false);
    }
  }

  function triggerGitHubSync() {
    if (ghSyncing) return;
    if (ghStatus.connected) {
      void handleSyncGitHub();
    } else {
      setErr("");
      setGhSyncMsg("");
      setGhSyncOpen(true);
    }
  }

  async function handleSaveGitHubScopes() {
    if (savingGitHubScopes) return;
    setSavingGitHubScopes(true);
    setErr("");
    try {
      await api("/api/github/scopes", {
        method: "PUT",
        body: JSON.stringify({
          include_all: githubIncludeAll,
          scopes: githubScopes.filter((scope) => scope.overridden).map(({ key, included }) => ({ key, included })),
        }),
      });
      setGhSyncMsg("GitHub sync scope saved.");
      await loadAll();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not save GitHub scope");
    } finally {
      setSavingGitHubScopes(false);
    }
  }

  function setGitHubIncludeAllScopes(includeAll: boolean) {
    setGitHubIncludeAll(includeAll);
    setGitHubScopes((scopes) => {
      const accountDefaults = new Map<string, boolean>();
      const next = scopes.map((scope) => {
        if (scope.type !== "account") return scope;
        const value = scope.overridden ? scope.included : includeAll;
        accountDefaults.set(scope.org_id, value);
        return { ...scope, included: value };
      });
      return next.map((scope) => scope.type === "repository" && !scope.overridden
        ? { ...scope, included: accountDefaults.get(scope.org_id) ?? includeAll }
        : scope);
    });
  }

  function setGitHubScopeIncluded(key: string, included: boolean) {
    setGitHubScopes((scopes) => {
      const selected = scopes.find((scope) => scope.key === key);
      if (selected?.type === "account") {
        return scopes.map((scope) => scope.org_id === selected.org_id
          ? { ...scope, included, overridden: scope.type === "account" ? included !== githubIncludeAll : false }
          : scope);
      }
      const accountIncluded = scopes.find((scope) => scope.type === "account" && scope.org_id === selected?.org_id)?.included ?? githubIncludeAll;
      return scopes.map((scope) => scope.key === key ? { ...scope, included, overridden: included !== accountIncluded } : scope);
    });
  }

  async function handleDisconnectGitHub(connectionId: string | undefined, totpCode: string) {
    if (ghDisconnecting || totpCode.length !== 6) return;
    setErr("");
    setGhSyncMsg("");
    setGhDisconnecting(true);
    try {
      await api(`/api/github/oauth${connectionId ? `?connection_id=${encodeURIComponent(connectionId)}` : ""}`, {
        method: "DELETE",
        headers: { "X-TOTP-Code": totpCode },
        body: JSON.stringify({ totp_code: totpCode }),
      });
      setConfirmDisconnectGhId(null);
      setGhDisconnectTotp("");
      await loadAll();
      setGhSyncMsg("GitHub account disconnected.");
      setGhSyncOpen(false);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not disconnect GitHub");
    } finally {
      setGhDisconnecting(false);
    }
  }

  async function handleCreateRepo(orgId: string, name: string) {
    const trimmed = name.trim();
    if (!trimmed || creatingScopeItem) return;
    setCreatingScopeItem(true);
    setErr("");
    try {
      await api("/api/repos", { method: "POST", body: JSON.stringify({ org_id: orgId, name: trimmed }) });
      setAddingRepoOrgId(null);
      setNewScopeName("");
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not create repository");
    } finally {
      setCreatingScopeItem(false);
    }
  }

  async function handleCreateFolder(name: string) {
    const trimmed = name.trim().replace(/\s+/g, "-");
    if (!trimmed || creatingScopeItem) return;
    setCreatingScopeItem(true);
    setErr("");
    try {
      const made = await api<{ id: string; org_id: string }>("/api/folders", { method: "POST", body: JSON.stringify({ name: trimmed }) });
      setAddingRepoOrgId(null);
      setNewScopeName("");
      await loadAll();
      setSelectedOrgId(made.org_id);
      setSelectedRepoId(made.id);
      setSelectedEnvId(null);
      setScopeToast({ message: `Made the folder ${trimmed}. Use Add to put a key, note or file in it.` });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not make the folder");
    } finally {
      setCreatingScopeItem(false);
    }
  }

  async function handleKeepRepo(repo: Repo) {
    setErr("");
    try {
      await api(`/api/repos/${encodeURIComponent(repo.id)}/keep`, { method: "POST" });
      await loadAll();
      setScopeToast({ message: `Kept ${repo.name} as your own folder. GitHub sync leaves it alone now.` });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not keep the folder");
    }
  }

  async function handleCreateEnv(repoId: string, name: string) {
    const trimmed = name.trim();
    if (!trimmed || creatingScopeItem) return;
    setCreatingScopeItem(true);
    setErr("");
    try {
      await api("/api/envs", { method: "POST", body: JSON.stringify({ repo_id: repoId, name: trimmed }) });
      setAddingEnvRepoId(null);
      setNewScopeName("");
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not create environment");
    } finally {
      setCreatingScopeItem(false);
    }
  }

  /** Before saving something typed: still signed in, as the same person? A sign-in from another tab counts. */
  async function checkSession(): Promise<boolean> {
    const session = await api<AuthStatus>("/api/auth/status", { cache: "no-store" });
    if (!session.authenticated || !session.csrfToken) {
      setSecretSessionRequired(true);
      return false;
    }
    if (session.username !== status?.username) {
      setSecretSessionRequired(true);
      setErr("Sign in to the same account that opened this vault before saving this draft.");
      return false;
    }
    setCsrfToken(session.csrfToken);
    setSecretSessionRequired(false);
    return true;
  }

  async function handleAddSecret(e: React.FormEvent) {
    e.preventDefault();
    if (savingSecret) return;
    if (!newService) {
      setErr("Search for and choose a service first.");
      return;
    }
    setErr("");
    setSavingSecret(true);
    try {
      if (!(await checkSession())) return;
      const service = await addDraft.resolveService(item => setCatalogue(items => [...items, item]));
      const sharingAcrossRepos = newShareAcrossRepos && newShareRepoIds.length > 1;
      const singleAssignedRepoId = newShareAcrossRepos && newShareRepoIds.length === 1 ? newShareRepoIds[0] : null;
      await api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          org_id: repos.find(repo => repo.id === singleAssignedRepoId)?.org_id ?? selectedOrgId,
          repo_id: sharingAcrossRepos ? null : singleAssignedRepoId ?? selectedRepoId,
          env_id: newShareAcrossRepos ? null : selectedEnvId,
          service,
          nickname: newNickname,
          high_risk: newHighRisk,
          access_preset: accessPreset,
          value: newValue,
          rate_per_minute: newRate === "" ? 0 : Number(newRate),
          ...(sharingAcrossRepos ? { org_visibility: "selected", selected_repo_ids: newShareRepoIds } : {}),
        }),
      });
      setNewValue("");
      setNewNickname("");
      setNewHighRisk(false);
      setNewShareAcrossRepos(false);
      setNewShareRepoIds([]);

      setNewRate("");
      setCustomIcon("");
      setAddOpen(false);
      serviceMenu.setOpen(false);
      setServiceFilter("");
      await loadAll();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setSecretSessionRequired(true);
      } else {
        setErr(e instanceof Error ? e.message : "Failed to save secret");
      }
    } finally {
      setSavingSecret(false);
    }
  }

  function startEditingSecret(secret: SecretMeta) {
    setAddOpen(false);
    setDeleteSecretId(null);
    setDeleteTotp("");
    setRevealTarget(null);
    hideRevealedKey(Boolean(revealedValue));
    setRevealTotp("");
    editDraft.reset(secret.service.replace(/^(github|cloudflare)-rw$/, "$1"), savedAccess(secret));
    setEditingSecretId(secret.id);
    setEditNickname(secret.nickname ?? "");
    setEditRate(secret.rate_per_minute === 0 ? "" : String(secret.rate_per_minute));
    setEditHighRisk(Boolean(secret.high_risk));
    setEditTotp("");
    setMoveScopeOpen(false);
    setMoveScopeOrgId(secret.org_id);
    setMoveScopeRepoId(secret.repo_id);
    setMoveScopeEnvId(secret.env_id);
    try { setMoveScopeSelectedRepoIds(JSON.parse(secret.selected_repo_ids_json || "[]") as string[]); } catch { setMoveScopeSelectedRepoIds([]); }
    setMoveScopeSelectedOrgIds(selectedOrgsForSecret(secret));
    setMoveScopeOrgVisibility(secret.org_visibility);
    setMoveScopeShareOpen(!secret.repo_id && (selectedOrgsForSecret(secret).length > 0 || (() => { try { return (JSON.parse(secret.selected_repo_ids_json || "[]") as string[]).length > 0; } catch { return false; } })()));
    setReplacementValue("");
    setErr("");
  }

  const editService = editDraft.newService;
  const editNeedsScopedWrites = editService === "github" || editService === "cloudflare";
  const editNeedsRepo = editService === "__custom__" || catalogueMap.get(editService)?.non_inheritable || (editNeedsScopedWrites && editDraft.accessPreset === "full");
  const invalidEditScope = editNeedsRepo && !moveScopeRepoId && moveScopeOrgVisibility === "all";

  function getSecretEditStepUp(secret: SecretMeta) {
    const oldOrigin = (() => {
      const u = catalogueMap.get(secret.service)?.base_url;
      try { return u ? new URL(u).origin : null; } catch { return null; }
    })();
    const newOrigin = (() => {
      const u = editService === "__custom__" ? editDraft.review.destination : catalogueMap.get(editService)?.base_url;
      try { return u ? new URL(u).origin : null; } catch { return null; }
    })();
    const originChanged = Boolean(oldOrigin && newOrigin && oldOrigin !== newOrigin);
    const accessExpanded = savedAccess(secret) === "read" && editDraft.accessPreset === "full";
    const nextRate = editRate === "" ? 0 : Number(editRate);
    const rateWidened =
      secret.rate_per_minute > 0 &&
      (nextRate === 0 || (Number.isFinite(nextRate) && nextRate > secret.rate_per_minute));
    const highRiskLowered = Boolean(secret.high_risk) && !editHighRisk;
    const oldSelectedRepoIds = (() => {
      try {
        const parsed = JSON.parse(secret.selected_repo_ids_json || "[]") as unknown;
        return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === "string") : [];
      } catch {
        return [];
      }
    })();
    const oldOrgIds = selectedOrgsForSecret(secret);
    const effOrgVis = moveScopeRepoId ? "selected" : moveScopeOrgVisibility;
    const scopeChanged =
      moveScopeOrgId !== secret.org_id ||
      moveScopeRepoId !== secret.repo_id ||
      moveScopeEnvId !== secret.env_id;
    const newAccountGrant =
      ((Boolean(secret.repo_id) || secret.org_visibility !== "all") && !moveScopeRepoId && effOrgVis === "all") ||
      (!moveScopeRepoId && moveScopeSelectedOrgIds.some((id) => !oldOrgIds.includes(id)));
    const addedRepos = !moveScopeRepoId && moveScopeSelectedRepoIds.some((id) => !oldSelectedRepoIds.includes(id));
    const keyReplaced = replacementValue.length > 0;
    const legacy = secret.service === editService + "-rw" && editDraft.accessPreset === "full";
    const serviceChanged = Boolean(editService && editService !== secret.service && !legacy);
    const needsStepUp = serviceChanged || originChanged || accessExpanded || rateWidened || highRiskLowered || scopeChanged || newAccountGrant || addedRepos || keyReplaced;
    return { oldOrigin, newOrigin, originChanged, serviceChanged, legacy, accessExpanded, rateWidened, highRiskLowered, scopeChanged, newAccountGrant, addedRepos, keyReplaced, effOrgVis, needsStepUp };
  }

  async function handleSaveSecretEdit(e: React.FormEvent, secret: SecretMeta) {
    e.preventDefault();
    if (savingSecretEdit || !editDraft.canSaveService || invalidEditScope) return;
    setSavingSecretEdit(true);
    setErr("");
    try {
      // The newly created service will only appear in the catalogue after a render.
      const stepUp = getSecretEditStepUp(secret);
      const service = await editDraft.resolveService(item => setCatalogue(items => [...items, item]));
      const accessChanged = editDraft.accessPreset !== savedAccess(secret);

      await api(`/api/secrets/${encodeURIComponent(secret.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          ...(!stepUp.legacy && (stepUp.serviceChanged || accessChanged) ? {
            service, access_preset: editDraft.accessPreset,
          } : {}),
          expected_version: secret.version,
          nickname: editNickname,
          rate_per_minute: editRate === "" ? 0 : Number(editRate),
          high_risk: editHighRisk,
          org_id: moveScopeOrgId,
          repo_id: moveScopeRepoId,
          env_id: moveScopeEnvId,
          selected_repo_ids: moveScopeRepoId ? [] : moveScopeSelectedRepoIds,
          selected_org_ids: moveScopeRepoId ? [] : moveScopeSelectedOrgIds,
          org_visibility: stepUp.effOrgVis,
          ...(replacementValue ? { value: replacementValue } : {}),
          ...(stepUp.needsStepUp ? { totp_code: editTotp, ...(stepUp.originChanged && stepUp.newOrigin ? { confirm_origin: stepUp.newOrigin } : {}) } : {}),
        }),
      });
      setEditingSecretId(null);
      setReplacementValue("");
      setEditTotp("");
      setSelectedOrgId(moveScopeOrgId);
      setSelectedRepoId(moveScopeRepoId);
      setSelectedEnvId(moveScopeEnvId);
      await loadAll();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Could not update this entry");
    } finally {
      setSavingSecretEdit(false);
    }
  }

  async function saveDraggedSecretScope(
    secret: SecretMeta,
    repoId: string | null,
    selectedRepoIds: string[],
    visibility: "selected" | "all",
    selectedOrgIds = selectedOrgsForSecret(secret),
    totpCode?: string,
  ) {
    await api(`/api/secrets/${encodeURIComponent(secret.id)}`, {
      method: "PATCH",
      body: JSON.stringify({
        nickname: secret.nickname ?? "",
        rate_per_minute: secret.rate_per_minute,
        high_risk: Boolean(secret.high_risk),
        org_id: secret.org_id,
        repo_id: repoId,
        env_id: null,
        selected_repo_ids: selectedRepoIds,
        selected_org_ids: selectedOrgIds,
        org_visibility: visibility,
        ...(totpCode ? { totp_code: totpCode.trim() } : {}),
      }),
    });
  }

  async function confirmPendingDragDrop(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingDragDrop) return;
    const code = dragTotpCode.replace(/\s+/g, "");
    if (!/^\d{6}$/.test(code)) {
      setDragTotpErr("Enter a 6-digit authenticator code.");
      return;
    }
    const job = pendingDragDrop;
    setDragTotpErr(null);
    setUpdatingDraggedSecretId(job.secret.id);
    try {
      await saveDraggedSecretScope(
        job.secret,
        job.repoId,
        job.selectedRepoIds,
        job.visibility,
        job.selectedOrgIds,
        code,
      );
      setPendingDragDrop(null);
      setDragTotpCode("");
      await loadAll();
      setScopeToast({
        message: job.successMessage,
        undo: async () => {
          await saveDraggedSecretScope(
            job.secret,
            job.previousScope.repoId,
            job.previousScope.repoIds,
            job.previousScope.visibility,
            job.previousScope.orgIds,
          );
          await loadAll();
          setScopeToast({ message: job.restoreMessage });
        },
      });
    } catch (error) {
      setDragTotpErr(error instanceof Error ? error.message : "Could not confirm scope change.");
    } finally {
      setUpdatingDraggedSecretId(null);
    }
  }

  async function handleSecretDrop(secretId: string, repoId: string) {
    setDragOverRepoId(null);
    setDragOverOrgId(null);
    setDraggingSecretId(null);
    const secret = secrets.find((item) => item.id === secretId);
    const repo = repos.find((item) => item.id === repoId);
    if (!secret || !repo) return;
    if (updatingDraggedSecretId) return;
    if (secret.env_id) {
      setScopeToast({ message: "Environment-only keys can be reassigned from Edit → Scope." });
      return;
    }
    if (selectedOrgsForSecret(secret).includes(repo.org_id)) {
      setScopeToast({ message: `This key is assigned to every repository in ${orgs.find((item) => item.id === repo.org_id)?.slug ?? "this account"}. Drop it on the account row or use Edit to change that assignment.` });
      return;
    }
    if (!secret.repo_id && secret.org_visibility === "all" && repo.org_id === secret.org_id) {
      setScopeToast({ message: "This key is already available in every repository in its account." });
      return;
    }

    const repoIds = selectedReposForSecret(secret);
    const isAssigned = repoIds.includes(repoId);
    const nextRepoIds = isAssigned ? repoIds.filter((id) => id !== repoId) : [...repoIds, repoId];
    const service = catalogueMap.get(secret.service);
    if (isAssigned && serviceRequiresRepoScope(service, secret.endpoints_json) && nextRepoIds.length === 0) {
      setScopeToast({ message: "This key needs at least one repository. Assign it elsewhere before removing its last repository." });
      return;
    }
    if (!isAssigned) {
      const conflict = secrets.find((other) => other.id !== secret.id
        && other.service === secret.service
        && !other.env_id
        && secretIsAssignedToRepo(other, repoId, catalogueMap.get(other.service), repo.org_id));
      if (conflict) {
        setScopeToast({ message: `Another ${service?.name ?? secret.service} key already applies to ${repo.name}. Resolve that entry first.` });
        return;
      }
    }

    const previousScope = {
      repoId: secret.repo_id,
      envId: secret.env_id,
      repoIds: secret.repo_id ? [] : selectedReposForSecret(secret),
      orgIds: selectedOrgsForSecret(secret),
      visibility: secret.org_visibility,
    };
    const nextVisibility: "selected" | "all" = secret.org_visibility === "all" && repo.org_id !== secret.org_id ? "all" : "selected";
    const repoLabel = repo.org_id === secret.org_id ? repo.name : `${orgs.find((item) => item.id === repo.org_id)?.slug ?? "Account"}/${repo.name}`;
    const successMessage = `${isAssigned ? "Removed" : "Added"} ${service?.name ?? secret.service} ${isAssigned ? "from" : "to"} ${repoLabel}.`;
    setUpdatingDraggedSecretId(secret.id);
    try {
      await saveDraggedSecretScope(secret, null, nextRepoIds, nextVisibility);
      await loadAll();
      setScopeToast({
        message: successMessage,
        undo: async () => {
          await saveDraggedSecretScope(secret, previousScope.repoId, previousScope.repoIds, previousScope.visibility);
          await loadAll();
          setScopeToast({ message: "Repository assignment restored." });
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : "Could not update this repository assignment.";
      if (/authenticator code/i.test(msg)) {
        setDragTotpCode("");
        setDragTotpErr(null);
        setPendingDragDrop({
          description: `${isAssigned ? "Remove" : "Assign"} ${service?.name ?? secret.service} ${isAssigned ? "from" : "to"} ${repoLabel}`,
          secret,
          repoId: null,
          selectedRepoIds: nextRepoIds,
          visibility: nextVisibility,
          selectedOrgIds: previousScope.orgIds,
          successMessage,
          previousScope,
          restoreMessage: "Repository assignment restored.",
        });
      } else {
        setScopeToast({ message: msg });
      }
    } finally {
      setUpdatingDraggedSecretId(null);
    }
  }

  async function handleSecretOrgDrop(secretId: string, orgId: string) {
    setDragOverRepoId(null);
    setDragOverOrgId(null);
    setDraggingSecretId(null);
    const secret = secrets.find((item) => item.id === secretId);
    const org = orgs.find((item) => item.id === orgId);
    if (!secret || !org || updatingDraggedSecretId) return;
    if (secret.env_id) {
      setScopeToast({ message: "Environment-only keys can be assigned to another account from Edit → Scope." });
      return;
    }
    if (!secret.repo_id && secret.org_id === orgId && secret.org_visibility === "all" && !serviceRequiresRepoScope(catalogueMap.get(secret.service), secret.endpoints_json)) {
      setScopeToast({ message: `This key is already available in every repository in ${org.slug}.` });
      return;
    }

    const repoIds = selectedReposForSecret(secret);
    const orgIds = selectedOrgsForSecret(secret);
    const isAssigned = orgIds.includes(orgId);
    const nextOrgIds = isAssigned ? orgIds.filter((id) => id !== orgId) : [...orgIds, orgId];
    const nextRepoIds = isAssigned ? repoIds.filter((repoId) => repos.find((repo) => repo.id === repoId)?.org_id !== orgId) : repoIds;
    const service = catalogueMap.get(secret.service);
    if (isAssigned && serviceRequiresRepoScope(service, secret.endpoints_json) && nextRepoIds.length === 0 && nextOrgIds.length === 0) {
      setScopeToast({ message: "This key needs at least one repository or explicitly assigned account." });
      return;
    }
    if (!isAssigned) {
      const orgRepoIds = new Set(repos.filter((repo) => repo.org_id === orgId).map((repo) => repo.id));
      const conflict = secrets.find((other) => other.id !== secret.id && other.service === secret.service && !other.env_id && (
        selectedOrgsForSecret(other).includes(orgId)
        || other.org_id === orgId && other.org_visibility === "all"
        || selectedReposForSecret(other).some((repoId) => orgRepoIds.has(repoId))
      ));
      if (conflict) {
        setScopeToast({ message: `Another ${service?.name ?? secret.service} key already applies in ${org.slug}. Resolve that entry first.` });
        return;
      }
    }

    const previousScope = { repoId: secret.repo_id, repoIds: secret.repo_id ? [] : repoIds, orgIds, visibility: secret.org_visibility };
    const nextVisibility: "selected" | "all" = secret.org_visibility === "all" ? "all" : "selected";
    const successMessage = `${isAssigned ? `Removed ${service?.name ?? secret.service} from` : `Assigned ${service?.name ?? secret.service} to`} all repositories in ${org.slug}.`;
    setUpdatingDraggedSecretId(secret.id);
    try {
      await saveDraggedSecretScope(secret, null, nextRepoIds, nextVisibility, nextOrgIds);
      await loadAll();
      setScopeToast({
        message: successMessage,
        undo: async () => {
          await saveDraggedSecretScope(secret, previousScope.repoId, previousScope.repoIds, previousScope.visibility, previousScope.orgIds);
          await loadAll();
          setScopeToast({ message: "Account assignment restored." });
        },
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : "Could not update this account assignment.";
      if (/authenticator code/i.test(msg)) {
        setDragTotpCode("");
        setDragTotpErr(null);
        setPendingDragDrop({
          description: `${isAssigned ? "Remove" : "Assign"} ${service?.name ?? secret.service} ${isAssigned ? "from" : "to"} all repositories in ${org.slug}`,
          secret,
          repoId: null,
          selectedRepoIds: nextRepoIds,
          visibility: nextVisibility,
          selectedOrgIds: nextOrgIds,
          successMessage,
          previousScope,
          restoreMessage: "Account assignment restored.",
        });
      } else {
        setScopeToast({ message: msg });
      }
    } finally {
      setUpdatingDraggedSecretId(null);
    }
  }

  async function handleReveal(e: React.FormEvent) {
    e.preventDefault();
    if (!revealTarget) return;
    const generation = sessionGeneration.current;
    setErr("");
    try {
      const res = await api<{ value: string }>(`/api/secrets/${encodeURIComponent(revealTarget.id)}/reveal`, {
        method: "POST",
        body: JSON.stringify({ totp_code: revealTotp }),
      });
      if (generation !== sessionGeneration.current) return;
      revealedKeyInSessionRef.current = true;
      setRevealedValue(res.value);
      setRevealExpiresAt(Date.now() + 30_000);
      setRevealSecondsLeft(30);
      setRevealTotp("");
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Reveal failed");
    }
  }

  async function handleClearKeyWarning(id: string) {
    if (clearingWarningId) return;
    setErr("");
    setClearingWarningId(id);
    try {
      await api(`/api/secrets/${encodeURIComponent(id)}/clear-warning`, { method: "POST" });
      setSecrets((current) => current.map((s) => s.id === id ? { ...s, last_provider_401_at: null } : s));
      // The button is gone now, so keep keyboard users in the same row.
      document.getElementById(`secret-used-${id}`)?.focus();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Failed to clear the warning");
    } finally {
      setClearingWarningId(null);
    }
  }

  async function handleDeleteSecret(e: React.FormEvent, id: string) {
    e.preventDefault();
    if (deletingSecret || deleteTotp.length !== 6) return;
    setErr("");
    setDeletingSecret(true);
    try {
      await api(`/api/secrets/${encodeURIComponent(id)}`, {
        method: "DELETE",
        body: JSON.stringify({ totp_code: deleteTotp }),
      });
      setDeleteSecretId(null);
      setDeleteTotp("");
      await loadAll();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Failed to delete secret");
    } finally {
      setDeletingSecret(false);
    }
  }

  const autoLookedUpCodeRef = useRef<string | null>(null);

  function clearCodeQueryParam() {
    const qs = new URLSearchParams(window.location.search);
    if (qs.has("code")) {
      qs.delete("code");
      const nextSearch = qs.toString();
      window.history.replaceState(
        window.history.state,
        "",
        `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`,
      );
    }
  }

  async function lookupCodeValue(rawCode: string) {
    const trimmed = rawCode.trim();
    if (!trimmed || lookingUpCode) return;
    setLookingUpCode(true);
    setErr("");
    setSshHostsLoadErr("");
    setApproveMsg("");
    setPairing(null);
    setDenyMsg("");
    try {
      const res = await api<{
        request: {
          id: string;
          kind?: "device" | "ssh" | "ssh_host";
          user_code: string;
          confirmation_phrase: string;
          ip: string;
          user_agent: string;
          os?: string;
          requested_scope?: string | null;
          signing_key_id?: string;
          signing_key_name?: string;
          ssh_host_hint?: string | null;
          ssh_hostname?: string | null;
          ssh_port?: number | null;
          ssh_allowed_users_json?: string | null;
          ssh_linux_user?: string | null;
          ssh_fingerprint?: string | null;
          ssh_device_name?: string | null;
          expires_at: number;
        };
      }>(`/api/device/pending?code=${encodeURIComponent(trimmed)}`);
      setPendingReq(res.request);
      if (res.request.kind === "ssh_host") {
        setEnrollSlug(res.request.ssh_host_hint ?? "");
        setEnrollHostname(res.request.ssh_hostname ?? "");
        setEnrollPort(String(res.request.ssh_port ?? 22));
        let parsedUsers: string[] = [];
        try {
          const p = JSON.parse(res.request.ssh_allowed_users_json ?? "[]") as unknown;
          if (Array.isArray(p)) parsedUsers = p.filter((u): u is string => typeof u === "string");
        } catch {
          parsedUsers = [];
        }
        setEnrollAllowedUsers(parsedUsers.join(", "));
      } else if (res.request.kind === "ssh") {
        setSshTtlSeconds(86400);
        try {
          const hRes = await api<{ hosts: SshHost[] }>("/api/ssh-hosts");
          setApproveSshHosts(hRes.hosts);
          const hint = (res.request.ssh_host_hint ?? "").toLowerCase();
          const matchedHost = hRes.hosts.find((h) => h.slug.toLowerCase() === hint) ?? hRes.hosts[0];
          setSelectedSshHostId(matchedHost?.id ?? "");
          const hintUser = res.request.ssh_linux_user ?? "";
          const matchedUser = matchedHost?.allowed_users.includes(hintUser)
            ? hintUser
            : (matchedHost?.allowed_users[0] ?? "");
          setSelectedSshUser(matchedUser);
        } catch (hostErr) {
          const msg = hostErr instanceof Error ? hostErr.message : "Failed to load SSH hosts";
          setApproveSshHosts([]);
          setSelectedSshHostId("");
          setSelectedSshUser("");
          setSshHostsLoadErr(msg);
          setErr(msg);
        }
      } else {
        setTtlSeconds(2 * 3600);
        setApproveMaxCalls(null);
        setGrantedScopes(res.request.requested_scope ? [res.request.requested_scope] : []);
        setShowAllScopesOpt(false);
        setApprovePolicyPreset("developer");
        setApproveDailyLimit(null);
        setApproveSpendUsd("");
        setApproveRepoOnly(false);
        setRequestedSigner(res.request.signing_key_name ?? null);
        setApproveAllowedServices(res.request.signing_key_id ?? "");
      }
    } catch (e) {
      setPendingReq(null);
      setErr(e instanceof Error ? e.message : "Code not found");
    } finally {
      setLookingUpCode(false);
    }
  }

  useEffect(() => {
    if (!status?.authenticated) return;
    const formatted = initialUrlCodeRef.current;
    if (!formatted || formatted.length < 9 || autoLookedUpCodeRef.current === formatted) return;
    initialUrlCodeRef.current = "";
    autoLookedUpCodeRef.current = formatted;
    setTab("security");
    setSecuritySection("devices");
    setPairCode(formatted);
    void lookupCodeValue(formatted);
  }, [status?.authenticated]);

  async function handleLookupCode(e: React.FormEvent) {
    e.preventDefault();
    await lookupCodeValue(pairCode);
  }

  function toggleScope(scope: string) {
    setGrantedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  async function handleApproveDevice(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingReq || approvingDeviceRef.current || denyingDevice || approveTotp.length !== 6) return;
    approvingDeviceRef.current = true;
    setApprovingDevice(true);
    setErr("");
    try {
      const payload = pendingReq.kind === "ssh_host"
        ? {
            user_code: pendingReq.user_code,
            ssh_slug: enrollSlug.trim().toLowerCase(),
            ssh_hostname: enrollHostname.trim(),
            ssh_port: Number(enrollPort) || 22,
            ssh_allowed_users: enrollAllowedUsers
              .split(/[,\s]+/)
              .map((u) => u.trim())
              .filter(Boolean),
            totp_code: approveTotp,
          }
        : pendingReq.kind === "ssh"
        ? {
            user_code: pendingReq.user_code,
            ssh_host_id: selectedSshHostId,
            ssh_linux_user: selectedSshUser,
            ttl_seconds: sshTtlSeconds,
            totp_code: approveTotp,
          }
        : {
            user_code: pendingReq.user_code,
            scopes: grantedScopes,
            ttl_seconds: ttlSeconds,
            max_calls: approveMaxCalls,
            policy_preset: approvePolicyPreset,
            daily_call_limit: approveDailyLimit,
            github_repo_only: approveRepoOnly,
            daily_spend_limit_micro_usd: approveSpendUsd === "" ? null : Math.round(Number(approveSpendUsd) * 1_000_000),
            allowed_services: parseAllowedServicesInput(approveAllowedServices),
            totp_code: approveTotp,
          };
      await api("/api/device/approve", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (pendingReq.kind === "ssh" || pendingReq.kind === "ssh_host") {
        setApproveMsg(`Approved ${pendingReq.user_code} (${pendingReq.confirmation_phrase}).`);
        setSshRefreshSignal((n) => n + 1);
        window.setTimeout(() => setSshRefreshSignal((n) => n + 1), 4000);
      } else {
        setPairing({ id: pendingReq.id, expires_at: pendingReq.expires_at });
        setApproveMsg("Approved. Waiting for the device to connect…");
      }
      setPendingReq(null);
      setPairCode("");
      setApproveTotp("");
      setTtlSeconds(2 * 3600);
      setSshTtlSeconds(86400);
      setApproveMaxCalls(null);
      setApprovePolicyPreset("developer");
      setApproveDailyLimit(null);
      setApproveSpendUsd("");
      setApproveRepoOnly(false);
      setApproveAllowedServices("");
      clearCodeQueryParam();
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Approval failed");
    } finally {
      approvingDeviceRef.current = false;
      setApprovingDevice(false);
    }
  }

  async function handleExportBackup(e: React.FormEvent) {
    e.preventDefault();
    if (exportingBackup) return;
    const passCheck = validateBackupPassphrase(backupPass);
    if (!passCheck.valid) {
      setErr(passCheck.reason ?? "Backup passphrase is too weak.");
      return;
    }
    setExportingBackup(true);
    setErr("");
    try {
      const bundle = await api<unknown>("/api/backup/export", {
        method: "POST",
        body: JSON.stringify({ passphrase: backupPass, totp_code: backupTotp }),
      });
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `nooops-backup-${new Date().toISOString().slice(0, 10)}.nps`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupTotp("");
      setPrivacyMsg("Encrypted backup downloaded (.nps). Keep the passphrase above; you’ll need it to restore the file.");
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Backup export failed");
    } finally {
      setExportingBackup(false);
    }
  }

  function clearRestoreFile() {
    setRestoreLegacy(false);
    setRestoreUrls([]);
    setRestoreFileName("");
    setRestoreFileSize(0);
    setRestoreBundle(null);
    if (restoreInputRef.current) restoreInputRef.current.value = "";
  }

  async function handleSelectRestoreFile(file: File | null) {
    setErr("");
    setPrivacyMsg("");
    if (!file) {
      clearRestoreFile();
      return;
    }
    const MAX_BACKUP_RESTORE_BYTES = 10 * 1024 * 1024;
    if (file.size > MAX_BACKUP_RESTORE_BYTES) {
      clearRestoreFile();
      setErr("Backup file exceeds the 10 MB size limit.");
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as { format?: string; ciphertext_b64?: string };
      if (!parsed || parsed.format !== "nooops-backup-v1" || typeof parsed.ciphertext_b64 !== "string") {
        throw new Error("That file does not look like a NoOops backup (.nps).");
      }
      setRestoreLegacy(false);
      setRestoreUrls([]);
      setRestoreFileName(file.name);
      setRestoreFileSize(file.size);
      setRestoreBundle(parsed);
    } catch (e) {
      clearRestoreFile();
      setErr(e instanceof Error ? e.message : "Could not read backup file");
    }
  }

  async function handleRestoreBackup(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!restoreBundle) {
      setErr("Choose a .nps or .nooops-backup file first.");
      return;
    }
    setErr("");
    setPrivacyMsg("");
    setRestoreBusy(true);
    try {
      const res = await api<{
        ok: boolean;
        restoredOrgs?: number;
        restoredRepos?: number;
        restoredCustomServices?: number;
        restoredSecrets: number;
        restoredItems?: number;
        restoredSigningKeys?: number;
      }>("/api/backup/restore", {
        method: "POST",
        body: JSON.stringify({
          passphrase: restorePass,
          totp_code: restoreTotp,
          bundle: restoreBundle,
          confirm_legacy_openface: restoreLegacy,
          confirm_service_urls: new FormData(e.currentTarget).getAll("confirmedServiceUrl"),
        }),
      });
      clearRestoreFile();
      setRestorePass("");
      setRestoreTotp("");
      await loadAll();
      const parts = [
        `${res.restoredSecrets} ${res.restoredSecrets === 1 ? "key" : "keys"}`,
        res.restoredSigningKeys ? `${res.restoredSigningKeys} ${res.restoredSigningKeys === 1 ? "signing key" : "signing keys"}` : "",
        res.restoredItems ? `${res.restoredItems} ${res.restoredItems === 1 ? "note or file" : "notes and files"}` : "",
        res.restoredOrgs ? `${res.restoredOrgs} ${res.restoredOrgs === 1 ? "folder" : "folders"}` : "",
        res.restoredCustomServices
          ? `${res.restoredCustomServices} custom ${res.restoredCustomServices === 1 ? "service" : "services"}`
          : "",
      ].filter(Boolean);
      setPrivacyMsg(`Backup restored: ${parts.join(", ")} imported into your vault.`);
    } catch (e) {
      setRestoreTotp("");
      if (e instanceof ApiError && e.serviceUrls) setRestoreUrls(e.serviceUrls);
      setErr(e instanceof Error ? e.message : "Backup restore failed");
    } finally {
      setRestoreBusy(false);
    }
  }

  if (!status) {
    return (
      <div className="min-h-screen bg-[#0B141C] flex items-center justify-center p-4 text-[#A3ACB6]">
        <InteractiveBackground />
        <div className="relative z-10 flex flex-col items-center gap-3 text-center">
          <span role={err ? "alert" : "status"}>{err || "Connecting to NoOops..."}</span>
          {err && (
            <button
              type="button"
              onClick={() => { setErr(""); void refreshStatus(); }}
              className="ui-btn-secondary px-4 py-2 text-xs"
            >
              Retry
            </button>
          )}
        </div>
      </div>
    );
  }

  if (!status.authenticated && (publicView === "register" || setupInfo)) {
    return (
      <div role="main" className="min-h-screen bg-[#0B141C] relative overflow-x-clip flex items-center justify-center px-4 pt-16 pb-8 sm:py-8">
        <InteractiveBackground />
        <a
          href="https://nooops.dev"
          className="absolute top-4 left-4 sm:top-6 sm:left-6 z-20 rounded-lg border border-[#29313A] bg-[#182028]/90 hover:bg-[#222B35] hover:border-white/20 px-3 py-2 min-h-[38px] text-xs font-medium text-[#A3ACB6] hover:text-[#DAE3EE] inline-flex items-center gap-1.5 transition backdrop-blur-md"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> nooops.dev
        </a>
        <div className="w-full max-w-md flex flex-col gap-6 relative z-10 animate-enter">
          <header className="flex flex-col items-center text-center gap-2">
            <a
              href="https://nooops.dev"
              title="NoOops website"
              className="flex flex-col items-center gap-2 hover:opacity-95 transition"
            >
              <OopsMascot className="h-20 w-auto" />
              <NoOopsWordmark className="h-11 w-auto" />
            </a>
          </header>
          <div className="rounded-xl glass-panel p-6 space-y-5">
            <div className="border-b border-white/15 pb-3">
              <h1 className="text-lg font-semibold">Create Your Vault</h1>
              <p className="text-xs text-[#A3ACB6]">
                Each account gets its own isolated, encrypted vault.
              </p>
            </div>

          {err && (
            <div role="alert" className="rounded-lg bg-[#93000A]/40 border border-[#FFB4AB]/40 p-3 text-sm text-[#FFDAD6]">
              {err}
            </div>
          )}

          {!setupInfo && !pendingEmailVerif && signUpState === "closed" ? (
            <div className="space-y-4">
              <p className="text-sm text-[#DAE3EE]">New accounts are closed on this server right now.</p>
              <button type="button" onClick={() => { setErr(""); navigateTo("/login", "login"); }} className="ui-btn-primary w-full py-2 text-sm">Go to sign in</button>
            </div>
          ) : !setupInfo && !pendingEmailVerif ? (
            <form onSubmit={handleRegister} className="space-y-4">
              {signUpState === "invite" && (inviteCheck === "valid" ? (
                <p role="status" className="flex items-center gap-2.5 rounded-lg glass-well p-3 text-sm text-[#DAE3EE]">
                  <CheckCircle2 aria-hidden="true" className="h-5 w-5 shrink-0 text-[#4BE277]" /> You’re invited. Your invite is ready to use.
                </p>
              ) : (
                <div>
                  <label htmlFor="register-invite" className="block text-xs text-[#A3ACB6] mb-1">Invite code</label>
                  <input
                    id="register-invite"
                    value={inviteCode}
                    onChange={(e) => setInviteCode(e.target.value)}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    autoComplete="off"
                    autoCapitalize="characters"
                    spellCheck={false}
                    maxLength={40}
                    aria-describedby="register-invite-help"
                    className="ui-input w-full px-3 py-2 font-mono text-sm"
                    required
                  />
                  <p id="register-invite-help" role="status" className={`mt-1.5 text-xs leading-relaxed ${inviteCheck === "invalid" ? "text-[#FFB95F]" : "text-[#A3ACB6]"}`}>
                    {inviteCheck === "invalid"
                      ? "This invite was used, cancelled or has expired. If you already started signing up with it, enter the same email and password to continue."
                      : "NoOops is invite-only for now. Ask someone who has an account for an invite."}
                  </p>
                </div>
              ))}
              <div>
                <label htmlFor="register-email" className="block text-xs text-[#A3ACB6] mb-1">Email</label>
                <input
                  id="register-email"
                  type="email"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="you@example.com"
                  autoComplete="email"
                  className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                  required
                />
              </div>
              <div>
                <label htmlFor="register-password" className="block text-xs text-[#A3ACB6] mb-1">
                  Password (min 12 chars)
                </label>
                <input
                  id="register-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                  required
                />
                <PasswordStrength password={password} username={username.split("@")[0] ?? ""} />
              </div>
              <label htmlFor="register-tos" className="flex items-start gap-2.5 text-xs leading-relaxed text-[#A3ACB6] cursor-pointer select-none">
                <input
                  id="register-tos"
                  type="checkbox"
                  checked={agreedToTerms}
                  onChange={(e) => setAgreedToTerms(e.target.checked)}
                  required
                  className="mt-0.5 h-4 w-4 rounded border-[#5A626C] bg-[#060F16] accent-[#22C55E] shrink-0"
                />
                <span>
                  I agree to the{" "}
                  <a className="underline text-[#4BE277]" href="https://nooops.dev/terms" target="_blank" rel="noopener noreferrer">Terms of Service</a> and{" "}
                  <a className="underline text-[#4BE277]" href="https://nooops.dev/eula" target="_blank" rel="noopener noreferrer">EULA</a>, and acknowledge the{" "}
                  <a className="underline text-[#4BE277]" href="https://nooops.dev/privacy" target="_blank" rel="noopener noreferrer">Privacy Policy</a> (links open in new tabs).
                </span>
              </label>
              <button
                disabled={authBusy || !agreedToTerms || !evaluatePassword(password, username.split("@")[0] ?? "").valid}
                className="ui-btn-primary w-full disabled:opacity-45 disabled:cursor-not-allowed py-2 text-sm"
              >
                {authBusy ? "Sending..." : "Send Verification Email →"}
              </button>
              <div className="text-center text-xs text-[#A3ACB6]">
                Already have a vault?{" "}
                <button
                  type="button"
                  onClick={() => {
                    setErr("");
                    navigateTo("/login", "login");
                  }}
                  className="text-[#4BE277] hover:underline font-medium"
                >
                  Sign in
                </button>
              </div>
            </form>
          ) : pendingEmailVerif ? (
            <form onSubmit={handleVerifyEmail} className="space-y-4">
              <div className="rounded-lg glass-well p-3 text-xs space-y-1">
                <p className="text-[#DAE3EE] font-medium">Confirm your email to continue</p>
                {codeInServerLog ? (
                  <p className="text-[#A3ACB6]">
                    This server does not send email. The 6-digit code for <span className="font-mono text-[#4BE277]">{username}</span> is in the server log. If you do not run this server, ask its owner.
                  </p>
                ) : (
                <p className="text-[#A3ACB6]">
                  We sent a 6-digit verification code to{" "}
                  <span className="font-mono text-[#4BE277]">{username}</span>.
                </p>
                )}
              </div>
              <div>
                <label htmlFor="emailVerifCode" className="block text-xs text-[#A3ACB6] mb-1">
                  6-digit email verification code
                </label>
                <input
                  id="emailVerifCode"
                  autoComplete="one-time-code"
                  value={emailVerifCode}
                  onChange={(e) => setEmailVerifCode(e.target.value)}
                  inputMode="numeric"
                  autoFocus
                  placeholder="000 000"
                  className="ui-code-input w-full"
                  required
                />
              </div>
              <button
                disabled={authBusy}
                className="ui-btn-primary w-full py-2 text-sm disabled:opacity-45"
              >
                {authBusy ? "Verifying..." : "Verify Email & Continue →"}
              </button>
              {resendMsg && <p role="status" className="text-xs text-[#4BE277]">{resendMsg}</p>}
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#A3ACB6]">
                <button
                  type="button"
                  onClick={() => {
                    setPendingEmailVerif(false);
                    setEmailVerifCode("");
                    setResendMsg("");
                    setErr("");
                  }}
                  className="hover:text-[#DAE3EE]"
                >
                  Change email
                </button>
                <button
                  type="button"
                  disabled={authBusy || resendCooldown > 0}
                  onClick={() => void handleResendVerification()}
                  className="text-[#4BE277] hover:underline disabled:opacity-50"
                >
                  {resendCooldown > 0 ? `Resend code (${resendCooldown}s)` : "Resend code"}
                </button>
              </div>
            </form>
          ) : setupInfo ? (
            <form onSubmit={handleConfirmRegister} className="space-y-4">
              <div className="rounded-lg glass-well p-3.5 text-xs space-y-3">
                <p className="text-[#DAE3EE] font-medium">
                  1. Scan this QR code in your authenticator app (or copy the secret key):
                </p>
                <QrCode value={setupInfo.otpauth_uri} size={156} />
                <div className="flex items-center justify-between gap-2 rounded-md bg-[#0B141C] border border-[#29313A]/80 px-2.5 py-2">
                  <code className="font-mono text-[#4BE277] break-all select-all text-[11px]">
                    {setupInfo.totp_secret}
                  </code>
                  <CopyButton
                    text={setupInfo.totp_secret}
                    sensitive
                    className="shrink-0 inline-flex items-center gap-1 rounded border border-[#29313A] bg-[#182028] hover:bg-[#222B35] px-2 py-1 text-[11px] text-[#DAE3EE]"
                  />
                </div>
              </div>
              <div className="rounded-lg bg-[#472A00]/60 border border-[#FFB95F]/40 p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[#FFDDB8] font-medium">
                    2. Save these single-use recovery codes somewhere safe:
                  </p>
                  <CopyButton
                    text={setupInfo.recovery_codes.join("\n")}
                    sensitive
                    className="shrink-0 inline-flex items-center gap-1 rounded border border-[#FFB95F]/30 bg-[#060F16]/50 hover:bg-[#060F16]/80 px-2 py-0.5 text-[11px] text-[#FFDDB8]"
                  />
                </div>
                <div className="grid grid-cols-2 gap-1 font-mono text-[#FFB95F] pt-1 tabular-nums">
                  {setupInfo.recovery_codes.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
              </div>
              <div>
                <label htmlFor="register-totp" className="block text-xs text-[#A3ACB6] mb-1">
                  3. Enter 6-digit TOTP code to confirm
                </label>
                <input
                  id="register-totp" autoComplete="one-time-code"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                  inputMode="numeric"
                  className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-center text-sm font-mono tracking-widest tabular-nums focus:border-[#4BE277]"
                  required
                />
              </div>
              <button className="w-full rounded-lg bg-[#22C55E] hover:bg-[#4BE277] text-[#002B10] py-2 text-sm font-semibold transition duration-100">
                Confirm &amp; Unlock Vault
              </button>
            </form>
          ) : null}
          </div>
        </div>
      </div>
    );
  }

  if (!status.authenticated && (publicView === "forgot" || publicView === "reset")) {
    return (
      <div role="main" className="min-h-screen bg-[#0B141C] relative overflow-x-clip flex items-center justify-center px-4 pt-16 pb-8 sm:py-8">
        <InteractiveBackground />
        <button
          type="button"
          onClick={() => navigateTo("/login", "login")}
          className="absolute top-4 left-4 sm:top-6 sm:left-6 z-20 rounded-lg border border-[#29313A] bg-[#182028]/90 hover:bg-[#222B35] hover:border-white/20 px-3 py-2 min-h-[38px] text-xs font-medium text-[#A3ACB6] hover:text-[#DAE3EE] inline-flex items-center gap-1.5 transition backdrop-blur-md"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Sign in
        </button>
        <div className="w-full max-w-md flex flex-col gap-5 relative z-10 animate-enter">
          <header className="flex flex-col items-center text-center gap-2">
            <a
              href="https://nooops.dev"
              title="NoOops website"
              className="flex flex-col items-center gap-2 hover:opacity-95 transition"
            >
              <OopsMascot className="h-20 w-auto" />
              <NoOopsWordmark className="h-11 w-auto" />
            </a>
          </header>

          <article className="glass-panel rounded-xl p-6 sm:p-8 space-y-4">
            <div className="border-b border-white/15 pb-3">
              <h1 className="text-base font-semibold text-[#DAE3EE]">Reset your password</h1>
              <p className="text-xs text-[#A3ACB6]">
                {resetToken
                  ? "Choose a new password (min 12 characters) for your vault."
                  : "Verify with your authenticator (or recovery code), or request a recovery email link."}
              </p>
            </div>

            {err && (
              <div role="alert" className="rounded-lg bg-[#93000A]/40 border border-[#FFB4AB]/40 p-3 text-sm text-[#FFDAD6]">
                {err}
              </div>
            )}
            {forgotMsg && (
              <div role="status" className="rounded-lg bg-[#22C55E]/15 border border-[#4BE277]/40 p-3 text-xs text-[#4BE277]">
                {forgotMsg}
              </div>
            )}

            {resetToken ? (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (authBusy) return;
                  setAuthBusy(true);
                  setErr("");
                  setForgotMsg("");
                  try {
                    await api("/api/auth/password/reset", {
                      method: "POST",
                      body: JSON.stringify({ reset_token: resetToken, new_password: forgotNewPass }),
                    });
                    setForgotNewPass("");
                    setForgotMsg("Password updated. You can sign in now.");
                  } catch (ex) {
                    setErr(ex instanceof Error ? ex.message : "Reset failed");
                  } finally {
                    setAuthBusy(false);
                  }
                }}
                className="space-y-4"
              >
                <div>
                  <label htmlFor="link-password" className="block text-xs text-[#A3ACB6] mb-1">
                    New password (min 12 chars)
                  </label>
                  <input
                    id="link-password"
                    type="password"
                    minLength={12}
                    autoComplete="new-password"
                    value={forgotNewPass}
                    onChange={(e) => setForgotNewPass(e.target.value)}
                    className="ui-input w-full px-3 py-2 text-sm"
                    required
                  />
                  <PasswordStrength password={forgotNewPass} username={username} />
                </div>
                {forgotMsg ? (
                  <button
                    type="button"
                    onClick={() => { setForgotMsg(""); setErr(""); navigateTo("/login", "login"); }}
                    className="ui-btn-primary w-full py-2.5 text-sm"
                  >
                    Sign in now →
                  </button>
                ) : (
                  <button
                    disabled={authBusy || !evaluatePassword(forgotNewPass, username).valid}
                    className="ui-btn-primary w-full disabled:opacity-45 disabled:cursor-not-allowed py-2.5 text-sm"
                  >
                    {authBusy ? "Updating..." : "Update Password"}
                  </button>
                )}
              </form>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg glass-well text-xs">
                  <button
                    aria-pressed={forgotMode === "code"}
                    type="button"
                    onClick={() => {
                      setForgotMode("code");
                      setErr("");
                      setForgotMsg("");
                    }}
                    className={`py-1.5 rounded-md font-medium transition ${
                      forgotMode === "code"
                        ? "bg-[#182028] text-[#DAE3EE]"
                        : "text-[#A3ACB6] hover:text-[#DAE3EE]"
                    }`}
                  >
                    TOTP / Recovery Code
                  </button>
                  <button
                    aria-pressed={forgotMode === "email"}
                    type="button"
                    onClick={() => {
                      setForgotMode("email");
                      setErr("");
                      setForgotMsg("");
                    }}
                    className={`py-1.5 rounded-md font-medium transition ${
                      forgotMode === "email"
                        ? "bg-[#182028] text-[#DAE3EE]"
                        : "text-[#A3ACB6] hover:text-[#DAE3EE]"
                    }`}
                  >
                    Email Link
                  </button>
                </div>

                {forgotMode === "code" ? (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      if (authBusy) return;
                      setAuthBusy(true);
                      setErr("");
                      setForgotMsg("");
                      try {
                        await api("/api/auth/password/reset", {
                          method: "POST",
                          body: JSON.stringify({
                            username,
                            code: forgotCode,
                            use_recovery: forgotUseRecovery,
                            new_password: forgotNewPass,
                          }),
                        });
                        setForgotCode("");
                        setForgotNewPass("");
                        setForgotMsg("Password updated! Return to Sign in with your new password.");
                      } catch (ex) {
                        setErr(ex instanceof Error ? ex.message : "Password reset failed");
                      } finally {
                        setAuthBusy(false);
                      }
                    }}
                    className="space-y-3.5"
                  >
                    <div>
                      <label htmlFor="reset-email" className="block text-xs text-[#A3ACB6] mb-1">Email</label>
                      <input
                        id="reset-email"
                        type="email"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="you@example.com"
                        autoComplete="email"
                        className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                        required
                      />
                    </div>
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label htmlFor="forgotCode" className="text-xs text-[#A3ACB6]">
                          {forgotUseRecovery ? "Single-use recovery code" : "6-digit TOTP code"}
                        </label>
                        <button
                          type="button"
                          onClick={() => {
                            setForgotUseRecovery((v) => !v);
                            setForgotCode("");
                          }}
                          className="text-xs text-[#4BE277] hover:underline"
                        >
                          {forgotUseRecovery ? "Use TOTP instead" : "Use recovery code"}
                        </button>
                      </div>
                      <input
                        id="forgotCode"
                        value={forgotCode}
                        onChange={(e) => setForgotCode(e.target.value)}
                        placeholder={forgotUseRecovery ? "8F4A-K92M" : "000 000"}
                        className={`w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono tracking-widest focus:border-[#4BE277] ${forgotUseRecovery ? "text-left" : "text-center"}`}
                        required
                      />
                    </div>
                    <div>
                      <label htmlFor="reset-password" className="block text-xs text-[#A3ACB6] mb-1">
                        New password (min 12 chars)
                      </label>
                      <input
                        id="reset-password"
                        type="password"
                        minLength={12}
                        autoComplete="new-password"
                        value={forgotNewPass}
                        onChange={(e) => setForgotNewPass(e.target.value)}
                        className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                        required
                      />
                      <PasswordStrength password={forgotNewPass} username={username} />
                    </div>
                    {forgotMsg ? (
                      <button
                        type="button"
                        onClick={() => { setForgotMsg(""); setErr(""); navigateTo("/login", "login"); }}
                        className="ui-btn-primary w-full py-2.5 text-sm"
                      >
                        Sign in now →
                      </button>
                    ) : (
                      <button
                        disabled={authBusy || !evaluatePassword(forgotNewPass, username).valid}
                        className="ui-btn-primary w-full disabled:opacity-45 disabled:cursor-not-allowed py-2.5 text-sm"
                      >
                        {authBusy ? "Resetting..." : "Reset Password"}
                      </button>
                    )}
                  </form>
                ) : (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      if (authBusy) return;
                      setAuthBusy(true);
                      setErr("");
                      setForgotMsg("");
                      try {
                        const res = await api<{ message: string }>("/api/auth/password/forgot-email", {
                          method: "POST",
                          body: JSON.stringify({ username }),
                        });
                        setForgotMsg(res.message);
                      } catch (ex) {
                        setErr(ex instanceof Error ? ex.message : "Failed to send reset email");
                      } finally {
                        setAuthBusy(false);
                      }
                    }}
                    className="space-y-3.5"
                  >
                    <div>
                      <label htmlFor="link-email" className="block text-xs text-[#A3ACB6] mb-1">Email</label>
                      <input
                        id="link-email"
                        type="email"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="you@example.com"
                        autoComplete="email"
                        className="ui-input w-full px-3 py-2 text-sm"
                        required
                      />
                    </div>
                    <button disabled={authBusy} className="ui-btn-primary w-full py-2.5 text-sm disabled:opacity-45">
                      {authBusy ? "Sending..." : "Send Reset Link"}
                    </button>
                  </form>
                )}
              </>
            )}
          </article>
        </div>
      </div>
    );
  }

  if (!status.authenticated) {
    return (
      <div role="main" className="min-h-screen bg-[#0B141C] relative overflow-x-clip flex items-center justify-center px-4 pt-16 pb-8 sm:py-8">
        <InteractiveBackground />
        <a
          href="https://nooops.dev"
          className="absolute top-4 left-4 sm:top-6 sm:left-6 z-20 rounded-lg border border-[#29313A] bg-[#182028]/90 hover:bg-[#222B35] hover:border-white/20 px-3 py-2 min-h-[38px] text-xs font-medium text-[#A3ACB6] hover:text-[#DAE3EE] inline-flex items-center gap-1.5 transition backdrop-blur-md"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> nooops.dev
        </a>
        <div className="w-full max-w-md flex flex-col gap-5 relative z-10 animate-enter">
          <header className="flex flex-col items-center text-center gap-2">
            <a
              href="https://nooops.dev"
              title="NoOops website"
              className="flex flex-col items-center gap-2 hover:opacity-95 transition"
            >
              <OopsMascot className="h-20 w-auto" />
              <NoOopsWordmark className="h-11 w-auto" />
            </a>
          </header>

          <article className="glass-panel rounded-xl p-6 sm:p-8 flex flex-col gap-4">
            <div className="flex flex-col gap-1 border-b border-white/15 pb-3">
              <div className="flex items-center justify-between gap-2">
                <h1 className="text-base font-semibold text-[#DAE3EE]">Welcome back</h1>
                <span className="font-mono text-xs px-2.5 py-0.5 rounded-full bg-[#182028] border border-[#29313A] text-[#A3ACB6] shrink-0">
                  Step {loginStep} of 2
                </span>
              </div>
              <p className="text-xs text-[#A3ACB6]">
                Let your tools use API keys without copying them into project files.
              </p>
            </div>

          {sessionExpiredBanner && (
            <div role="status" className="rounded-lg bg-[#222B33] border border-[#FFB95F]/40 p-3 text-sm text-[#FFB95F]">
              Your session expired. Please sign in again.
            </div>
          )}
          {err && (
            <div role="alert" className="rounded-lg bg-[#93000A]/40 border border-[#FFB4AB]/40 p-3 text-sm text-[#FFDAD6]">
              {err}
            </div>
          )}

          {loginStep === 1 && loginPasskeySupported() && (
            <>
              <button type="button" disabled={authBusy} onClick={() => void handlePasskeyLogin()} className="ui-btn-secondary inline-flex w-full min-h-[44px] items-center justify-center gap-2 py-2.5 text-sm font-medium disabled:opacity-45">
                <Fingerprint aria-hidden="true" className="h-5 w-5 text-[#4BE277]" /> Sign in with a passkey
              </button>
              <div className="flex items-center gap-3 text-xs text-[#A3ACB6]"><span aria-hidden="true" className="h-px flex-1 bg-[#29313A]" />or use your password<span aria-hidden="true" className="h-px flex-1 bg-[#29313A]" /></div>
            </>
          )}
          {loginStep === 1 ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setErr("");
                if (username.trim() && password) setLoginStep(2);
              }}
              className="space-y-4"
            >
              <div>
                <label htmlFor="login-email" className="block text-xs text-[#A3ACB6] mb-1">Email</label>
                <input
                  id="login-email"
                  name="username"
                  type="email"
                  autoComplete="email"
                  placeholder="you@example.com"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                  required
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="login-password" className="text-xs text-[#A3ACB6]">Password</label>
                  <button
                    type="button"
                    onClick={() => {
                      setErr("");
                      setForgotMsg("");
                      navigateTo("/forgot-password", "forgot");
                    }}
                    className="text-xs text-[#A3ACB6] hover:text-[#4BE277] hover:underline"
                  >
                    Forgot password?
                  </button>
                </div>
                <div className="relative">
                  <input
                    id="login-password"
                    name="password"
                    type={showPass ? "text" : "password"}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 pr-9 text-sm focus:border-[#4BE277]"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    aria-label={showPass ? "Hide password" : "Show password"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#A3ACB6] hover:text-[#DAE3EE]"
                  >
                    {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
              <label htmlFor="login-remember" className="flex items-start gap-2.5 text-xs leading-relaxed text-[#A3ACB6] cursor-pointer select-none">
                <input
                  id="login-remember"
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="mt-0.5 shrink-0"
                />
                <span>
                  <span className="block text-sm text-[#DAE3EE]">Keep me signed in on this device</span>
                  For up to 30 days, or until 7 days without use. Leave it off on shared devices.
                </span>
              </label>
              <button disabled={authBusy} className="ui-btn-primary w-full py-2.5 min-h-[44px] text-sm disabled:opacity-45">
                {authBusy ? "Checking..." : "Continue →"}
              </button>
              {signUpState !== "closed" && (
              <div className="text-center text-xs text-[#A3ACB6]">
                {signUpState === "invite" ? "Have an invite?" : "Need a vault?"}{" "}
                <button
                  type="button"
                  onClick={() => {
                    setErr("");
                    navigateTo("/register", "register");
                  }}
                  className="text-[#4BE277] hover:underline font-medium"
                >
                  Create account
                </button>
              </div>
              )}
            </form>
          ) : (
            <form onSubmit={handleLogin} className="space-y-4">
              <div className="rounded-lg glass-well px-3 py-2 text-xs flex items-center justify-between">
                <span className="text-[#A3ACB6]">
                  Signing in as <span className="font-mono text-[#DAE3EE]">{username}</span>
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setLoginStep(1);
                    setTotpCode("");
                    setErr("");
                  }}
                  className="text-[#4BE277] hover:underline"
                >
                  Change
                </button>
              </div>
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <label htmlFor="login-totp" className="text-xs font-medium text-[#DAE3EE]">
                    {useRecoveryLogin
                      ? "Single-use recovery code"
                      : "6-digit authenticator code (TOTP)"}
                  </label>
                  <span className="font-mono text-xs text-[#4BE277]">
                    {useRecoveryLogin ? "Consumed once" : "From your phone"}
                  </span>
                </div>
                <input
                  id="login-totp"
                  name="totp"
                  autoComplete={useRecoveryLogin ? "off" : "one-time-code"}
                  inputMode={useRecoveryLogin ? "text" : "numeric"}
                  autoFocus
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder={useRecoveryLogin ? "8F4A-K92M" : "000 000"}
                  className={`w-full rounded-lg border border-[#5A626C] bg-[#060F16] px-3 py-2.5 text-base font-mono tracking-widest tabular-nums focus:border-[#4BE277] focus:ring-1 focus:ring-[#4BE277] ${useRecoveryLogin ? "text-left" : "text-center"}`}
                  required
                />
                <div className="mt-2 flex items-center justify-between gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setUseRecoveryLogin((v) => !v);
                      setTotpCode("");
                      setErr("");
                    }}
                    className="text-[#A3ACB6] hover:text-[#4BE277] underline underline-offset-2 text-left"
                  >
                    {useRecoveryLogin
                      ? "Use 6-digit authenticator code instead"
                      : "Lost your phone? Use a recovery code"}
                  </button>
                  <span className="font-mono text-[#A3ACB6] shrink-0">5 tries · 15m lock</span>
                </div>
              </div>
              <button disabled={authBusy} className="ui-btn-primary w-full py-2.5 min-h-[44px] text-sm disabled:opacity-45">
                {authBusy ? "Signing in..." : "Sign in"}
              </button>
            </form>
          )}
          </article>

          <footer className="glass-chip rounded-lg px-3.5 py-2 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-[#A3ACB6]">
            <div className="flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-[#4BE277] shrink-0" />
              <span>Personal API Key Vault &amp; Credential Broker</span>
            </div>
            <span className="font-mono text-[#A3ACB6]">TLS 1.3 · AES-256-GCM</span>
          </footer>
          <nav aria-label="NoOops external links" className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-xs text-[#A3ACB6]">
            <a href="https://nooops.dev/docs" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Docs</a>
            <a href="https://nooops.dev/security" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Security</a>
            <a href="https://nooops.dev/privacy" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Privacy</a>
            <a href="https://nooops.dev/terms" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Terms</a>
            <a href="https://nooops.dev/accessibility" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Accessibility</a>
            <a href="https://github.com/nooops-dev/nooops" target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Source (AGPL-3.0)</a>
          </nav>
        </div>
      </div>
    );
  }

  const activeRepo = repos.find((r) => r.id === selectedRepoId);
  const activeOrg = orgs.find((o) => o.id === selectedOrgId) ?? orgs[0];
  const activeOrgRepos = repos.filter((r) => r.org_id === (activeOrg?.id ?? ""));
  const highlightedSecret = secrets.find((secret) => secret.id === (highlightSecretId ?? draggingSecretId)) ?? null;
  const highlightedRepoIds = (() => {
    if (!highlightedSecret) return new Set<string>();
    const ids = new Set(selectedReposForSecret(highlightedSecret));
    selectedOrgsForSecret(highlightedSecret).forEach((orgId) => repos.filter((repo) => repo.org_id === orgId).forEach((repo) => ids.add(repo.id)));
    if (!highlightedSecret.repo_id && highlightedSecret.org_visibility === "all") {
      repos.filter((repo) => repo.org_id === highlightedSecret.org_id).forEach((repo) => ids.add(repo.id));
    }
    return ids;
  })();
  const draggedSecret = secrets.find((secret) => secret.id === draggingSecretId) ?? null;
  const newRequiresRepoScope = newService === "__custom__"
    || Boolean(catalogueMap.get(newService)?.non_inheritable)
    || ((newService === "github" || newService === "cloudflare") && accessPreset === "full");
  const showSecretScopeColumn = !selectedRepoId;
  const secretColumnCount = showSecretScopeColumn ? 4 : 3;
  const vaultEmpty = visibleSecrets.length === 0 && visibleItems.length === 0 && visibleSigningKeys.length === 0;

  /** "3 keys, 1 signing key, 1 note or file" for the counts in the tree. */
  const countLabel = (keys: number, held: number, signing = 0) => [
    `${keys} ${keys === 1 ? "key" : "keys"}`,
    signing ? `${signing} ${signing === 1 ? "signing key" : "signing keys"}` : "",
    held ? `${held} ${held === 1 ? "note or file" : "notes and files"}` : "",
  ].filter(Boolean).join(", ");
  const itemPlaces: DropdownGroup<string>[] = orgs.map((org) => ({
    title: accountName(org),
    options: [
      { value: placeKey({ org_id: org.id, repo_id: null, env_id: null }), label: `${accountName(org)} (top level)` },
      ...repos.filter((repo) => repo.org_id === org.id).flatMap((repo) => [
        { value: placeKey({ org_id: org.id, repo_id: repo.id, env_id: null }), label: repo.name },
        ...envs.filter((env) => env.repo_id === repo.id).map((env) => ({ value: placeKey({ org_id: org.id, repo_id: repo.id, env_id: env.id }), label: `${repo.name} / ${env.name}` })),
      ]),
    ],
  }));
  const itemWhere = (item: VaultItem) => [accountName(orgs.find((org) => org.id === item.org_id)), repos.find((repo) => repo.id === item.repo_id)?.name, envs.find((env) => env.id === item.env_id)?.name].filter(Boolean).join("/");
  const addTitle = `Add to ${envs.find((env) => env.id === selectedEnvId)?.name ?? activeRepo?.name ?? accountName(activeOrg, "the vault")}`;
  const sessionNotice = secretSessionRequired && (
    <div role="alert" className="rounded-lg border border-[#FFB95F]/40 bg-[#FFB95F]/5 p-3 text-sm space-y-2">
      <p>Your sign-in session ended. Your draft is still here. Sign in to this account in a new tab, then return and save again.</p>
      <a href="/login" target="_blank" rel="noopener noreferrer" className="inline-flex min-h-10 items-center text-[#4BE277] underline">Sign in in a new tab</a>
      <p className="text-xs text-[#A3ACB6]">Keep this tab open, or the draft is lost.</p>
    </div>
  );
  const itemDraft = (unsaved: boolean) => { itemDraftRef.current = unsaved; };

  function closeRevealModal() {
    const hadRevealed = Boolean(revealedValue);
    setRevealTarget(null);
    setRevealTotp("");
    hideRevealedKey(hadRevealed);
    setErr("");
  }

  function renderInlineRevealBar(serviceName: string) {
    return (
      <div className={`animate-row relative overflow-hidden rounded-lg glass-well border ${revealedValue ? "border-[#4BE277]/35" : "border-[#FFB95F]/35"}`}>
        <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
          {!revealedValue ? (
            <>
              <div className="flex items-center gap-2 min-w-0">
                <span className="inline-flex items-center gap-1 rounded-md bg-[#472A00]/75 border border-[#FFB95F]/40 px-2 py-0.5 font-mono text-xs text-[#FFDDB8] shrink-0">
                  <ShieldCheck className="w-3 h-3" /> 2FA
                </span>
                <span className="text-[#A3ACB6] leading-snug">
                  Enter 6-digit code to reveal <strong className="text-[#DAE3EE] font-medium">{serviceName}</strong> (logged · never paste into an AI chat)
                </span>
                {err && <span role="alert" className="text-[#FFB4AB] font-medium">{err}</span>}
              </div>
              <form onSubmit={(event) => void handleReveal(event)} className="flex items-center gap-2 shrink-0">
                <input
                  aria-label="6-digit authenticator code"
                  autoComplete="off"
                  autoFocus
                  value={revealTotp}
                  onChange={(event) => setRevealTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
                  inputMode="numeric"
                  placeholder="000 000"
                  className="ui-code-input w-32 py-1.5 text-xs focus:border-[#FFB95F]"
                  required
                />
                <button className="ui-btn-primary px-3 py-1.5 text-xs whitespace-nowrap">Reveal key</button>
                <button type="button" onClick={closeRevealModal} className="ui-btn-secondary px-2.5 py-1.5 text-xs whitespace-nowrap">Cancel</button>
              </form>
            </>
          ) : (
            <>
              <div className="flex items-center gap-2.5 min-w-0 flex-1">
                <span role="timer" className={`inline-flex items-center rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-xs tabular-nums shrink-0 ${revealSecondsLeft <= 10 ? "text-[#FFB95F]" : "text-[#4BE277]"}`}>
                  {revealSecondsLeft}s
                </span>
                <code tabIndex={0} className="select-all break-all rounded border border-[#29313A] bg-[#060F16] px-2.5 py-1 font-mono text-xs text-[#4BE277]">
                  {revealedValue}
                </code>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <CopyButton
                  text={revealedValue}
                  sensitive
                  label="Copy key"
                  className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs whitespace-nowrap"
                />
                <button type="button" onClick={closeRevealModal} className="ui-btn-secondary px-2.5 py-1.5 text-xs whitespace-nowrap">Hide</button>
              </div>
            </>
          )}
        </div>
      </div>
    );
  }

  function renderRevealBody(serviceName: string) {
    return (
      <div className="min-w-0 flex-1 space-y-3">
        <div>
          <h3 className="text-sm font-semibold text-[#DAE3EE]">Reveal {serviceName} key</h3>
          <p className="mt-1 text-xs text-[#A3ACB6]">Enter a fresh 6-digit authenticator code. This reveal is recorded in the audit log - never paste revealed keys into an AI chat or prompt.</p>
        </div>
        {err && <div role="alert" className="text-sm text-[#FFB4AB]">{err}</div>}
        {!revealedValue ? (
          <form onSubmit={(event) => void handleReveal(event)} className="flex flex-wrap items-end gap-2">
            <label className="block w-full sm:max-w-xs text-xs text-[#A3ACB6]">Authenticator code
              <input
                aria-label="6-digit authenticator code"
                autoComplete="off"
                value={revealTotp}
                onChange={(event) => setRevealTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
                inputMode="numeric"
                placeholder="000 000"
                className="ui-code-input mt-1 w-full focus:border-[#FFB95F]"
                required
              />
            </label>
            <button className="rounded-lg bg-[#22C55E] px-4 py-2 text-xs font-semibold text-[#002B10] hover:bg-[#4BE277]">Reveal key</button>
            <button type="button" onClick={closeRevealModal} className="rounded-lg border border-[#29313A] px-3 py-2 text-xs text-[#A3ACB6] hover:text-[#DAE3EE]">Cancel</button>
          </form>
        ) : (
          <div className="space-y-3">
            <div tabIndex={0} className="select-all break-all rounded-lg border border-[#4BE277]/40 bg-[#060F16] p-3 font-mono text-xs text-[#4BE277]">{revealedValue}</div>
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#A3ACB6] tabular-nums">
              <span role="timer" className={`rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-xs ${revealSecondsLeft <= 10 ? "text-[#FFB95F]" : "text-[#4BE277]"}`}>Auto-hides in {revealSecondsLeft}s</span>
              <div className="flex items-center gap-2">
                <CopyButton
                  text={revealedValue}
                  sensitive
                  label="Copy key"
                  className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
                />
                <button type="button" onClick={closeRevealModal} className="ui-btn-secondary px-3 py-1.5 text-xs">Hide key</button>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div
      className="min-h-screen md:h-screen md:overflow-hidden bg-[#0B141C] flex flex-col relative overscroll-y-contain"
      onTouchStart={(e) => {
        if (pullRefreshing || mobileScopeOpen || ghSyncOpen) return;
        if (window.scrollY <= 0 && e.touches.length === 1) {
          pullStartY.current = e.touches[0]!.clientY;
        } else {
          pullStartY.current = null;
        }
      }}
      onTouchMove={(e) => {
        if (pullStartY.current === null || pullRefreshing) return;
        if (window.scrollY > 0) {
          pullStartY.current = null;
          setPullDistance(0);
          return;
        }
        const delta = e.touches[0]!.clientY - pullStartY.current;
        if (delta > 6) {
          const damped = Math.min(84, Math.round((delta - 6) * 0.48));
          setPullDistance(damped);
        } else {
          setPullDistance(0);
        }
      }}
      onTouchEnd={() => {
        if (pullStartY.current === null) return;
        pullStartY.current = null;
        if (pullDistance >= 54 && !pullRefreshing) {
          setPullRefreshing(true);
          setPullDistance(48);
          void loadAll().finally(() => {
            setPullRefreshing(false);
            setPullDistance(0);
          });
        } else {
          setPullDistance(0);
        }
      }}
      onTouchCancel={() => {
        pullStartY.current = null;
        if (!pullRefreshing) setPullDistance(0);
      }}
    >
      <a href="#dashboard" className="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:bg-[#141C24] focus:p-3">Skip to main content</a>
      <InteractiveBackground avoidPanels />
      <header className="fixed top-0 inset-x-0 md:sticky z-30 bg-[#141C24]/90 backdrop-blur-xl backdrop-saturate-150 border-b border-[#29313A]/80 px-3 sm:px-4 lg:px-6 py-2 sm:py-2.5 shadow-[inset_0_-1px_0_0_rgba(255,255,255,0.06)]">
        <div className="flex items-center justify-between gap-2 sm:gap-3">
          <div className="flex items-center gap-3 sm:gap-4 min-w-0">
            <a href="/" aria-label="Go to NoOops home" title="Go to NoOops home" className="inline-flex items-center rounded">
              <NoOopsLockup className="h-5 sm:h-6 w-auto shrink-0" />
            </a>
          </div>

          <nav className="hidden md:flex items-center gap-1 text-sm">
            {(
              [
                ["vault", "Vault", KeyRound],
                ["security", "Access", ShieldCheck],
                ["settings", "Settings", SlidersHorizontal],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                aria-current={tab === id ? "page" : undefined}
                key={id}
                onClick={() => navigateDashboard(id)}
                className={`flex items-center gap-1.5 px-2.5 lg:px-3 py-1.5 min-h-[38px] whitespace-nowrap shrink-0 rounded transition duration-100 ${
                  tab === id
                    ? "bg-[#222B33] border border-[#29313A] text-[#DAE3EE]"
                    : "text-[#A3ACB6] hover:text-[#DAE3EE] hover:bg-[#182028]"
                }`}
              >
                <Icon className={`w-4 h-4 ${tab === id ? "text-[#4BE277]" : ""}`} />
                {label}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                triggerGitHubSync();
              }}
              disabled={ghSyncing}
              aria-label="Sync GitHub"
              title="Sync GitHub"
              className="lg:hidden inline-flex items-center justify-center gap-1.5 h-9 px-2.5 rounded-lg border border-[#29313A] bg-[#182028] text-xs font-medium text-[#A3ACB6] hover:text-[#4BE277] hover:border-white/20 disabled:opacity-60"
            >
              <RefreshCw className={`w-4 h-4 ${ghSyncing ? "animate-spin text-[#4BE277]" : ""}`} />
              <span className="hidden sm:inline">{ghSyncing ? "Syncing..." : "Sync"}</span>
            </button>
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => {
                  const next = !notifOpen;
                  setNotifOpen(next);
                  if (next) void refreshNotifications();
                }}
                aria-expanded={notifOpen}
                aria-haspopup="dialog"
                title="Notifications"
                aria-label={`Notifications${unreadNotifCount > 0 ? ` (${unreadNotifCount} unread)` : ""}`}
                className={`relative inline-flex items-center justify-center gap-1.5 h-9 px-2.5 rounded-lg border lg:border-0 text-xs font-medium ${
                  notifOpen
                    ? "border-[#4BE277]/50 bg-[#222B33] text-[#4BE277]"
                    : "border-[#29313A] bg-[#182028] lg:bg-transparent text-[#A3ACB6] hover:text-[#4BE277] hover:bg-[#222B33]"
                }`}
              >
                <Bell className="w-4 h-4" />
                {unreadNotifCount > 0 && (
                  <span
                    className={`min-w-[18px] h-[18px] px-1 rounded-md font-mono text-[10px] font-semibold inline-flex items-center justify-center tabular-nums ${
                      notifications.some((n) => n.read_at === null && (n.severity === "warn" || n.severity === "critical"))
                        ? "bg-[#FFB95F] text-[#0B141C]"
                        : "bg-[#22C55E] text-[#002B10]"
                    }`}
                  >
                    {unreadNotifCount > 99 ? "99+" : unreadNotifCount}
                  </span>
                )}
              </button>
              {notifOpen && (
                <div className="fixed inset-x-3 top-[58px] sm:absolute sm:inset-x-auto sm:right-0 sm:top-full sm:mt-2 sm:w-96 z-50">
                  <div
                    role="dialog"
                    aria-label="Notifications"
                    className="rounded-xl glass-panel p-3.5 shadow-2xl space-y-3"
                  >
                    <div className="flex items-center justify-between gap-2 border-b border-[#29313A] pb-2.5">
                      <span className="font-headline text-base text-[#DAE3EE]">Notifications</span>
                      <div className="flex items-center gap-2">
                        {unreadNotifCount > 0 && (
                          <button
                            type="button"
                            onClick={async () => {
                              try {
                                await api("/api/notifications/read", { method: "POST", body: JSON.stringify({ all: true }) });
                                setNotifications((list) => list.map((item) => ({ ...item, read_at: item.read_at ?? Math.floor(Date.now() / 1000) })));
                                setUnreadNotifCount(0);
                              } catch (e) {
                                setErr(e instanceof Error ? e.message : "Could not mark notifications as read");
                              }
                            }}
                            className="text-xs text-[#4BE277] hover:underline"
                          >
                            Mark all read
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setNotifOpen(false)}
                          aria-label="Close notifications"
                          className="inline-flex h-7 w-7 items-center justify-center rounded text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#DAE3EE]"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                    {notifications.length === 0 ? (
                      <p className="py-6 text-center text-xs text-[#A3ACB6]">No notifications yet.</p>
                    ) : (
                      <ul className="max-h-80 overflow-y-auto space-y-2 pr-1">
                        {notifications.map((n) => {
                          const ts = formatDateTime24(n.created_at * 1000, true, unitSystem);
                          const sevColor =
                            n.severity === "critical"
                              ? "text-[#FFB4AB]"
                              : n.severity === "warn"
                                ? "text-[#FFB95F]"
                                : "text-[#4BE277]";
                          const targetRepo = n.repo_id ? repos.find((r) => r.id === n.repo_id) : null;
                          const markOneRead = async () => {
                            if (n.read_at !== null) return;
                            try {
                              await api("/api/notifications/read", { method: "POST", body: JSON.stringify({ id: n.id }) });
                              setNotifications((list) => list.map((item) => item.id === n.id ? { ...item, read_at: Math.floor(Date.now() / 1000) } : item));
                              setUnreadNotifCount((c) => Math.max(0, c - 1));
                            } catch (e) {
                              setErr(e instanceof Error ? e.message : "Could not mark notification as read");
                            }
                          };
                          return (
                            <li key={n.id} className="glass-well rounded-lg p-2.5 space-y-1.5">
                              <div className="flex items-start justify-between gap-2">
                                <div className="flex items-center gap-1.5 min-w-0">
                                  <span className={`rounded-md bg-[#222B33] px-1.5 py-0.5 text-[10px] font-semibold uppercase ${sevColor}`}>
                                    {n.severity === "critical" ? "Alert" : n.severity === "warn" ? "Action" : "Info"}
                                  </span>
                                  <span className={`text-xs font-semibold truncate ${n.read_at === null ? "text-[#DAE3EE]" : "text-[#A3ACB6]"}`}>
                                    {sanitizeSingleLineText(n.title)}
                                  </span>
                                </div>
                                <button
                                  type="button"
                                  aria-label="Dismiss notification"
                                  onClick={async () => {
                                    try {
                                      await api(`/api/notifications/${encodeURIComponent(n.id)}`, { method: "DELETE" });
                                      setNotifications((list) => list.filter((item) => item.id !== n.id));
                                      if (n.read_at === null) setUnreadNotifCount((c) => Math.max(0, c - 1));
                                    } catch (e) {
                                      setErr(e instanceof Error ? e.message : "Could not dismiss notification");
                                    }
                                  }}
                                  className="inline-flex h-6 w-6 items-center justify-center rounded text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#DAE3EE] shrink-0"
                                >
                                  <X className="w-3.5 h-3.5" />
                                </button>
                              </div>
                              <p className="text-xs text-[#A3ACB6] leading-relaxed">{sanitizeDisplayText(n.body)}</p>
                              <div className="flex items-center justify-between gap-2 pt-0.5">
                                <span className="font-mono text-[10px] text-[#A3ACB6] tabular-nums">{ts}</span>
                                <div className="flex items-center gap-3">
                                  {n.read_at === null && !targetRepo && (
                                    <button
                                      type="button"
                                      onClick={() => void markOneRead()}
                                      className="text-xs text-[#4BE277] hover:underline"
                                    >
                                      Mark read
                                    </button>
                                  )}
                                  {targetRepo && (
                                    <button
                                      type="button"
                                      onClick={async () => {
                                        navigateDashboard("vault", securitySection, settingsSection);
                                        setOrgFilter("");
                                        setHideEmptyRepos(false);
                                        setOpenOrgIds((ids) => ids.includes(targetRepo.org_id) ? ids : [...ids, targetRepo.org_id]);
                                        if (hiddenRepoIds.includes(targetRepo.id)) {
                                          setShowHiddenRepos(true);
                                        }
                                        setSelectedOrgId(targetRepo.org_id);
                                        setSelectedRepoId(targetRepo.id);
                                        setSelectedEnvId(null);
                                        setNotifOpen(false);
                                        await markOneRead();
                                      }}
                                      className="text-xs font-semibold text-[#FFB95F] hover:underline"
                                    >
                                      Open repo →
                                    </button>
                                  )}
                                </div>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>
                </div>
              )}
            </div>
            {status.site_admin && (
              <a href="/admin" className="hidden lg:inline-flex items-center justify-center gap-1.5 h-9 px-2.5 rounded-lg text-xs font-medium text-[#A3ACB6] hover:text-[#4BE277] hover:bg-[#222B33]">
                <Lock className="w-4 h-4" /> Admin
              </a>
            )}
            <button
              type="button"
              onClick={() => setGuideOpen((o) => !o)}
              aria-pressed={guideOpen}
              title="Toggle Workspace Guide sidebar"
              aria-label="Toggle Workspace Guide"
              className={`inline-flex items-center justify-center gap-1.5 h-9 px-2.5 rounded-lg border lg:border-0 text-xs font-medium ${
                guideOpen
                  ? "border-[#4BE277]/50 bg-[#222B33] text-[#4BE277]"
                  : "border-[#29313A] bg-[#182028] lg:bg-transparent text-[#A3ACB6] hover:text-[#4BE277] hover:bg-[#222B33]"
              }`}
            >
              <HelpCircle className="w-4 h-4" />
              <span className="hidden lg:inline">Help</span>
            </button>
            <button
              type="button"
              onClick={handleLogout}
              title="Sign out of this browser session"
              aria-label="Sign out"
              className="lg:hidden inline-flex items-center justify-center h-9 w-9 rounded-lg border border-[#29313A] bg-[#182028] text-[#A3ACB6] hover:text-[#FFB4AB] hover:bg-[#222B33]"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {!addOpen && !editingSecretId && !deleteSecretId && !ghSyncOpen && !revealTarget && (err || ghSyncing || ghSyncMsg || scopeToast) && (
        <div aria-live="polite" aria-atomic="false" className="fixed left-1/2 z-40 flex w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 flex-col gap-2" style={{ bottom: "calc(env(safe-area-inset-bottom, 0px) + 3.75rem)" }}>
          {err && <div role="alert" className="flex items-center justify-between gap-3 rounded-lg border border-[#FFB4AB]/40 bg-[#93000A]/85 px-4 py-3 text-sm text-[#FFDAD6] shadow-[0_12px_32px_rgba(0,0,0,0.4)] backdrop-blur-xl"><span>{err}</span><button onClick={() => setErr("")} aria-label="Dismiss error" className="shrink-0 rounded px-2 py-1 text-xs underline">Dismiss</button></div>}
          {ghSyncing && <div role="status" className="flex items-center gap-2.5 rounded-lg border border-[#4BE277]/40 bg-[#111B23]/95 px-4 py-3 text-sm text-[#4BE277] shadow-[0_12px_32px_rgba(0,0,0,0.4)] backdrop-blur-xl"><RefreshCw className="h-4 w-4 shrink-0"/><span>Syncing GitHub organizations and repositories…</span></div>}
          {!ghSyncing && ghSyncMsg && <div role="status" className="flex items-center justify-between gap-3 rounded-lg border border-[#4BE277]/40 bg-[#111B23]/95 px-4 py-3 text-sm text-[#4BE277] shadow-[0_12px_32px_rgba(0,0,0,0.4)] backdrop-blur-xl"><span>{ghSyncMsg}</span><button type="button" onClick={() => setGhSyncMsg("")} aria-label="Dismiss notification" className="shrink-0 rounded px-2 py-1 text-xs underline">Dismiss</button></div>}
          {scopeToast && <div role="status" className="flex items-center justify-between gap-3 rounded-lg border border-[#4BE277]/40 bg-[#111B23]/95 px-4 py-3 text-sm text-[#4BE277] shadow-[0_12px_32px_rgba(0,0,0,0.4)] backdrop-blur-xl"><span>{scopeToast.message}</span><div className="flex shrink-0 items-center gap-2">{scopeToast.undo && <button type="button" onClick={async () => { try { await scopeToast.undo?.(); } catch (error) { setScopeToast({ message: error instanceof Error ? error.message : "Could not restore the previous assignment." }); } }} className="rounded px-2 py-1 text-xs font-semibold underline">Undo</button>}<button type="button" onClick={() => setScopeToast(null)} aria-label="Dismiss notification" className="rounded px-2 py-1 text-xs underline">Dismiss</button></div></div>}
        </div>
      )}

      <main
        id="dashboard"
        tabIndex={-1}
        className={`relative flex-1 min-h-0 flex flex-col pt-[53px] md:pt-0 transition-[transform,padding] duration-150 ease-out ${guideOpen ? "md:pr-[380px] lg:pr-[400px]" : ""}`}
        style={pullDistance > 0 ? { transform: `translateY(${pullDistance}px)` } : undefined}
      >
        {(pullDistance > 0 || pullRefreshing) && (
          <div
            aria-live="polite"
            className="lg:hidden pointer-events-none absolute inset-x-0 -top-11 flex items-center justify-center"
          >
            <span className="inline-flex items-center gap-2 rounded-full border border-[#29313A] bg-[#141C24]/95 px-3 py-1.5 text-xs text-[#DAE3EE] shadow-lg">
              <RefreshCw
                className={`w-3.5 h-3.5 text-[#4BE277] ${pullRefreshing ? "animate-spin" : ""}`}
                style={!pullRefreshing ? { transform: `rotate(${Math.min(180, pullDistance * 3)}deg)` } : undefined}
              />
              <span>
                {pullRefreshing
                  ? "Refreshing vault…"
                  : pullDistance >= 54
                    ? "Release to refresh"
                    : "Pull to refresh"}
              </span>
            </span>
          </div>
        )}
        {tab === "vault" && (() => {
          const sidebarFooter = (
            <div className="rounded-lg border border-[#29313A] bg-[#141C24]/80 px-3 py-2 flex items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <span className="w-2 h-2 rounded-full bg-[#4BE277] shrink-0" />
                <span className="font-mono text-[#DAE3EE] truncate">{status.username}</span>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                aria-label="Sign out"
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#FFB4AB]"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          );
          return (
          <div key="vault" className="animate-view flex-1 md:min-h-0 md:overflow-y-auto tall:overflow-hidden flex flex-col lg:grid" style={{ gridTemplateColumns: `${sidebarWidth}px minmax(0, 1fr)` }}>
            {/* Full account → repository → environment tree */}
            <ScopePanel open={mobileScopeOpen} close={() => setMobileScopeOpen(false)} width={sidebarWidth} setWidth={setSidebarWidth} footer={sidebarFooter}>
              <div className="flex h-full min-h-0 flex-col gap-4">
              <div className="shrink-0 space-y-3">
              <div className="flex items-center justify-between px-1">
                <span className="text-xs font-medium text-[#A3ACB6] uppercase tracking-wider">Accounts</span>
                <button type="button" onClick={triggerGitHubSync} disabled={ghSyncing} title={ghStatus.connected ? `Sync GitHub (@${ghStatus.github_login})` : "Import your GitHub orgs and repos"} className="hidden lg:inline-flex text-xs items-center gap-1 text-[#4BE277] hover:underline disabled:opacity-60">
                  <RefreshCw className={`w-3 h-3 ${ghSyncing ? "animate-spin" : ""}`} />{ghSyncing ? "Syncing..." : "Sync GitHub"}
                </button>
              </div>
              <input type="search" aria-label="Filter accounts or scopes" value={orgFilter} onChange={(e) => setOrgFilter(e.target.value)} placeholder="Filter folders, repos..." className="w-full px-2 py-1.5 rounded-sm bg-[#060F16] border border-[#29313A] text-xs text-[#DAE3EE] focus:border-[#4BE277]" />
              </div>
              <div className="flex min-h-0 flex-1 flex-col gap-2">
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-1 px-1">
                <span className="text-xs font-medium text-[#A3ACB6] uppercase tracking-wider">Scope tree</span>
                <div className="flex items-center gap-1">
                  <button type="button" aria-pressed={hideEmptyRepos} onClick={() => setHideEmptyRepos((v) => !v)} className={`text-xs px-1.5 py-0.5 rounded-sm ${hideEmptyRepos ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}>Hide empty</button>
                  <button type="button" aria-pressed={hideDotGithub} onClick={() => setHideDotGithub((v) => !v)} className={`text-xs px-1.5 py-0.5 rounded-sm ${hideDotGithub ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}>Hide .github</button>
                </div>
              </div>
              {hiddenRepoIds.some((id) => repos.some((r) => r.id === id)) && (
                <div className="flex shrink-0 items-center justify-between gap-2 px-1">
                  <button
                    type="button"
                    aria-pressed={showHiddenRepos}
                    onClick={() => setShowHiddenRepos((v) => !v)}
                    className={`text-xs px-1.5 py-0.5 rounded-sm ${showHiddenRepos ? "bg-[#222B33] text-[#4BE277]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}
                  >
                    {showHiddenRepos ? "Hide hidden" : `Show hidden (${hiddenRepoIds.filter((id) => repos.some((r) => r.id === id)).length})`}
                  </button>
                  {showHiddenRepos && (
                    <button
                      type="button"
                      onClick={() => { setHiddenRepoIds([]); setShowHiddenRepos(false); }}
                      className="text-xs text-[#A3ACB6] hover:text-[#4BE277]"
                    >
                      Unhide all
                    </button>
                  )}
                </div>
              )}
              <div className="scope-tree-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain pr-1">
              <ul className="space-y-1">
                {(() => {
                  const secretBelongsToOrg = (secret: SecretMeta | null | undefined, orgId: string): boolean => {
                    if (!secret) return false;
                    const sRepos = selectedReposForSecret(secret);
                    const sOrgs = selectedOrgsForSecret(secret);
                    const hasExplicitTargets = !secret.repo_id && secret.org_visibility === "selected" && (sRepos.length > 0 || sOrgs.length > 0);
                    return (
                      sOrgs.includes(orgId) ||
                      sRepos.some((repoId) => repos.some((repo) => repo.id === repoId && repo.org_id === orgId)) ||
                      (!hasExplicitTargets && secret.org_id === orgId)
                    );
                  };
                  const tree = [orgs.find((o) => o.is_folders) ?? NO_FOLDERS_YET, ...orgs.filter((o) => !o.is_folders)];
                  return tree.filter((o) => {
                  if (o.is_folders && !orgFilter) return true;
                  const owner = (o.display_name || o.slug).toLowerCase();
                  const accountPreference = savedGitHubScopes.find((scope) => scope.key === `org:${owner}`)?.included ?? true;
                  const hasIncludedRepoOverride = savedGitHubScopes.some((scope) => scope.org_id === o.id && scope.type === "repository" && scope.included);
                  const hasHighlightedRepo = repos.some((repo) => repo.org_id === o.id && highlightedRepoIds.has(repo.id));
                  const highlightedHere = secretBelongsToOrg(highlightedSecret, o.id);
                  return (accountPreference || hasIncludedRepoOverride || hasHighlightedRepo || highlightedHere || Boolean(draggedSecret)) && (!orgFilter || accountName(o).toLowerCase().includes(orgFilter.toLowerCase()) || repos.some((r) => r.org_id === o.id && r.name.toLowerCase().includes(orgFilter.toLowerCase())) || hasHighlightedRepo || highlightedHere || Boolean(draggedSecret));
                }).map((o) => {
                  const orgRepos = repos.filter((r) => r.org_id === o.id);
                  const highlightedHere = secretBelongsToOrg(highlightedSecret, o.id);
                  const draggedHere = secretBelongsToOrg(draggedSecret, o.id);
                  const ownFolders = Boolean(o.is_folders);
                  const label = accountName(o);
                  const orgOpen = (ownFolders ? !foldersClosed : openOrgIds.includes(o.id)) || Boolean(orgFilter) || orgRepos.some((repo) => highlightedRepoIds.has(repo.id)) || highlightedHere || draggedHere || dragExpandedOrgId === o.id || Boolean(dragOverRepoId && orgRepos.some((repo) => repo.id === dragOverRepoId));
                  const orgKeyCount = secrets.filter((secret) => secretBelongsToOrg(secret, o.id)).length;
                  const orgItemCount = items.filter((item) => item.org_id === o.id).length;
                  const orgSigningCount = signingKeys.filter((sk) => sk.org_id === o.id).length;
                  const orgHighlighted = highlightedHere;
                  const orgDropAssigned = Boolean(draggedSecret && (selectedOrgsForSecret(draggedSecret).includes(o.id) || draggedSecret.org_id === o.id && draggedSecret.org_visibility === "all" && !serviceRequiresRepoScope(catalogueMap.get(draggedSecret.service), draggedSecret.endpoints_json)));
                  return <li key={o.id} data-highlighted={orgHighlighted || undefined} className="scope-account space-y-0.5 rounded-lg">
                    <div
                      onDragOver={(event) => { if (draggedSecret && !updatingDraggedSecretId && !ownFolders) { event.preventDefault(); event.dataTransfer.dropEffect = "move"; setDragOverRepoId(null); setDragOverOrgId(o.id); setDragExpandedOrgId(o.id); } }}
                      onDragLeave={(event) => { if (event.currentTarget.contains(event.relatedTarget as Node | null)) return; setDragOverOrgId((current) => current === o.id ? null : current); }}
                      onDrop={(event) => { event.preventDefault(); if (ownFolders) return; const secretId = event.dataTransfer.getData("text/plain") || draggingSecretId; if (secretId) void handleSecretOrgDrop(secretId, o.id); }}
                      data-drop-target={dragOverOrgId === o.id || undefined}
                      className={`scope-account-heading flex items-center gap-1 rounded ${dragOverOrgId === o.id ? "bg-[#4BE277]/10 outline outline-1 outline-dashed outline-[#4BE277]" : selectedOrgId === o.id && !selectedRepoId ? "bg-[#222B33]" : "hover:bg-[#141C24]"}`}
                      title={draggedSecret && !ownFolders ? orgDropAssigned ? `Drop to remove ${catalogueMap.get(draggedSecret.service)?.name ?? draggedSecret.service} from ${o.slug}` : `Drop to assign ${catalogueMap.get(draggedSecret.service)?.name ?? draggedSecret.service} across ${o.slug}` : undefined}
                    >
                      <button type="button" aria-label={`${orgOpen ? "Collapse" : "Expand"} ${label}`} aria-expanded={orgOpen} onClick={() => ownFolders ? setFoldersClosed(orgOpen) : setOpenOrgIds((ids) => orgOpen ? ids.filter((id) => id !== o.id) : [...ids, o.id])} className="flex items-center justify-center w-10 h-11 lg:w-auto lg:h-auto lg:p-1.5 text-[#A3ACB6] hover:text-[#4BE277] shrink-0">
                        {orgOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                      </button>
                      <button type="button" aria-pressed={o.id === selectedOrgId && !selectedRepoId} onClick={() => { if (o === NO_FOLDERS_YET) { setFoldersClosed(orgOpen); return; } setSelectedOrgId(o.id); setSelectedRepoId(null); setSelectedEnvId(null); setMobileScopeOpen(false); }} className={`flex min-w-0 flex-1 items-center gap-2 min-h-[44px] lg:min-h-0 py-2.5 lg:py-2 pr-1 text-left text-sm ${selectedOrgId === o.id && !selectedRepoId ? "text-[#4BE277] font-medium" : "text-[#DAE3EE]"}`}>
                        {ownFolders ? <FolderOpen className="w-4 h-4 shrink-0 text-[#4BE277]" /> : o.is_personal ? <User className="w-4 h-4 shrink-0 text-[#4BE277]" /> : <Building2 className="w-4 h-4 shrink-0 text-[#A3ACB6]" />}
                        <span className="truncate" title={label}>{label}</span><span className="ml-auto font-mono text-xs text-[#A3ACB6]" title={`${countLabel(orgKeyCount, orgItemCount, orgSigningCount)} (includes inherited keys)`} aria-label={countLabel(orgKeyCount, orgItemCount, orgSigningCount)}>{orgKeyCount + orgItemCount + orgSigningCount}</span>
                      </button>
                      <button type="button" onClick={() => { setAddingEnvRepoId(null); setAddingRepoOrgId(o.id); setNewScopeName(""); if (ownFolders) setFoldersClosed(false); else setOpenOrgIds((prev) => prev.includes(o.id) ? prev : [...prev, o.id]); }} aria-label={ownFolders ? "New folder" : `Add repository to ${o.slug}`} title={ownFolders ? "New folder" : "Add repository"} className="flex items-center justify-center w-10 h-11 lg:w-auto lg:h-auto lg:p-1.5 text-[#A3ACB6] hover:text-[#4BE277] shrink-0"><Plus className="w-4 h-4 lg:w-3.5 lg:h-3.5" /></button>
                    </div>
                    {addingRepoOrgId === o.id && (
                      <form
                        onSubmit={(e) => { e.preventDefault(); void (ownFolders ? handleCreateFolder(newScopeName) : handleCreateRepo(o.id, newScopeName)); }}
                        className="ml-3 mb-1.5 flex items-center gap-1 border-l border-[#29313A] pl-2"
                      >
                        <input
                          autoFocus
                          aria-label={ownFolders ? "New folder name" : `New repository name for ${o.slug}`}
                          maxLength={64}
                          value={newScopeName}
                          onChange={(e) => setNewScopeName(e.target.value)}
                          placeholder={ownFolders ? "e.g. homelab" : "repo name (e.g. api)"}
                          className="ui-input flex-1 px-2 py-1 text-xs font-mono"
                          required
                        />
                        <button type="submit" disabled={creatingScopeItem} className="ui-btn-primary px-2 py-1 text-[11px] disabled:opacity-50">{creatingScopeItem ? "Adding..." : "Add"}</button>
                        <button type="button" onClick={() => { setAddingRepoOrgId(null); setNewScopeName(""); }} className="ui-btn-secondary px-2 py-1 text-[11px]">Cancel</button>
                      </form>
                    )}
                    <div className="scope-account-disclosure" data-open={orgOpen} aria-hidden={!orgOpen} inert={!orgOpen}>
                    <div className="scope-account-branches ml-3 border-l border-[#29313A] pl-2 space-y-0.5">
                      {(() => {
                        const filteredOrgRepos = orgRepos.filter((r) => { const count = secrets.filter((s) => secretIsAssignedToRepo(s, r.id, catalogueMap.get(s.service), r.org_id)).length + items.filter((item) => item.repo_id === r.id).length + signingKeys.filter((sk) => sk.repo_id === r.id).length; const owner = (o.display_name || o.slug).toLowerCase(); const included = Boolean(r.is_manual) || (savedGitHubScopes.find((scope) => scope.key === `repo:${owner}/${r.name.toLowerCase()}`)?.included ?? (savedGitHubScopes.find((scope) => scope.key === `org:${owner}`)?.included ?? true)); const isDotGithubHidden = hideDotGithub && r.name.toLowerCase() === ".github"; const isManuallyHidden = hiddenRepoIds.includes(r.id); const isMarked = highlightedRepoIds.has(r.id) || Boolean(draggedSecret); const visibleAfterHide = showHiddenRepos || (!isManuallyHidden && !isDotGithubHidden); return (included || isMarked) && (visibleAfterHide || isMarked) && (!(hideEmptyRepos && count === 0 && !r.is_manual) || isMarked) && (!orgFilter || r.name.toLowerCase().includes(orgFilter.toLowerCase()) || label.toLowerCase().includes(orgFilter.toLowerCase()) || isMarked); });
                        if (filteredOrgRepos.length === 0) {
                          if (ownFolders && orgRepos.length === 0) return addingRepoOrgId === o.id ? null : <button type="button" onClick={() => { setAddingEnvRepoId(null); setAddingRepoOrgId(o.id); setNewScopeName(""); }} className="flex min-h-[44px] w-full items-center gap-2 rounded px-2 text-left text-xs text-[#A3ACB6] hover:bg-[#141C24] hover:text-[#4BE277] lg:min-h-0 lg:py-2"><Plus className="h-3.5 w-3.5 shrink-0" />Make your first folder</button>;
                          return <p className="px-2 py-1.5 text-xs text-[#A3ACB6]">{ownFolders ? "No matching folders." : "No matching repositories."}</p>;
                        }
                        return filteredOrgRepos.map((r) => {
                        const isManuallyHidden = hiddenRepoIds.includes(r.id);
                        const isSelected = selectedOrgId === o.id && selectedRepoId === r.id && !selectedEnvId;
                        const rEnvs = envs.filter((e) => e.repo_id === r.id);
                        const repoKeyCount = secrets.filter((s) => secretIsAssignedToRepo(s, r.id, catalogueMap.get(s.service), r.org_id)).length;
                        const repoItemCount = items.filter((item) => item.repo_id === r.id).length;
                        const repoSigningCount = signingKeys.filter((sk) => sk.repo_id === r.id).length;
                        const isHighlighted = highlightedRepoIds.has(r.id);
                        const isDropTarget = dragOverRepoId === r.id;
                        const draggedKeyIsHere = Boolean(draggedSecret && secretIsAssignedToRepo(draggedSecret, r.id, catalogueMap.get(draggedSecret.service), r.org_id));
                        const draggedKeyIsEverywhere = Boolean(draggedSecret && r.org_id === draggedSecret.org_id && !draggedSecret.repo_id && draggedSecret.org_visibility === "all" && !serviceRequiresRepoScope(catalogueMap.get(draggedSecret.service), draggedSecret.endpoints_json));
                        const draggedKeyNeedsAnotherRepo = Boolean(draggedSecret && serviceRequiresRepoScope(catalogueMap.get(draggedSecret.service), draggedSecret.endpoints_json) && selectedReposForSecret(draggedSecret).length <= 1);
                        const sharedSecretCount = secrets.filter((secret) => !secret.repo_id && (selectedOrgsForSecret(secret).includes(r.org_id) || selectedReposForSecret(secret).includes(r.id) && (selectedReposForSecret(secret).length > 1 || secret.org_visibility === "all" && secret.org_id !== r.org_id))).length;
                        const dropLabel = draggedKeyIsEverywhere ? "Already available" : draggedKeyIsHere ? draggedKeyNeedsAnotherRepo ? "Keep one assigned" : "Drop to remove" : "Drop to add";
                        return <div key={r.id}>
                          <div
                            onDragOver={(event) => { if (draggedSecret && !updatingDraggedSecretId) { event.preventDefault(); event.dataTransfer.dropEffect = "move"; setDragOverOrgId(null); setDragOverRepoId(r.id); setDragExpandedOrgId(o.id); } }}
                            onDragLeave={(event) => { if (event.currentTarget.contains(event.relatedTarget as Node | null)) return; setDragOverRepoId((current) => current === r.id ? null : current); }}
                            onDrop={(event) => { event.preventDefault(); const secretId = event.dataTransfer.getData("text/plain") || draggingSecretId; if (secretId) void handleSecretDrop(secretId, r.id); }}
                            data-highlighted={isHighlighted || undefined}
                            data-drop-target={isDropTarget || undefined}
                            className={`group/repo scope-repo-row flex items-center gap-1 rounded transition-colors ${isManuallyHidden ? "opacity-60" : ""} ${isDropTarget ? draggedKeyIsHere ? "bg-[#FFB4AB]/10 outline outline-1 outline-dashed outline-[#FFB4AB]" : "bg-[#4BE277]/10 outline outline-1 outline-dashed outline-[#4BE277]" : isHighlighted ? "" : isSelected ? "bg-[#222B33]" : "hover:bg-[#141C24]"}`}
                            title={draggedSecret ? dropLabel : undefined}
                          >
                            <button type="button" aria-pressed={isSelected} onClick={() => { setSelectedOrgId(o.id); setSelectedRepoId(r.id); setSelectedEnvId(null); setMobileScopeOpen(false); }} className={`flex min-w-0 flex-1 items-center gap-2 rounded min-h-[44px] lg:min-h-0 px-2 py-2.5 lg:py-2 text-left text-sm ${r.github_missing_at ? "text-[#FFB95F]" : isDropTarget ? draggedKeyIsHere ? "text-[#FFDAD6]" : "text-[#4BE277]" : isHighlighted ? "text-[#DAE3EE]" : isSelected ? "text-[#4BE277] font-medium" : "text-[#DAE3EE]"}`}>
                              {r.github_missing_at ? (
                                <AlertTriangle className="w-4 h-4 shrink-0 text-[#FFB95F]" />
                              ) : r.is_manual ? (
                                <Folder className="scope-repo-icon w-4 h-4 shrink-0 text-[#4BE277]"/>
                              ) : (
                                <GitRepo className="scope-repo-icon w-4 h-4 shrink-0 text-[#A3ACB6]"/>
                              )}
                              <span className="truncate" title={r.github_missing_at ? `${r.name}: no longer on GitHub` : r.is_manual ? `${r.name}: your own folder, not on GitHub` : r.name}>{r.name}</span>
                              {r.github_missing_at ? <span className="sr-only">, no longer on GitHub</span> : Boolean(r.is_manual) && !ownFolders && <span className="sr-only">, not on GitHub</span>}
                              {sharedSecretCount > 0 && <span title={`${sharedSecretCount} shared key${sharedSecretCount === 1 ? "" : "s"}`}><KeyRound className="h-3.5 w-3.5 shrink-0 text-[#4BE277]" /></span>}
                              {isDropTarget && <span className={`shrink-0 rounded border px-1 py-0.5 text-[9px] ${draggedKeyIsHere ? "border-[#FFB4AB]/40 text-[#FFB4AB]" : "border-[#4BE277]/40 text-[#4BE277]"}`}>{dropLabel}</span>}
                              <span className="ml-auto font-mono text-xs text-[#A3ACB6]" title={`${countLabel(repoKeyCount, repoItemCount, repoSigningCount)} (includes inherited keys)`} aria-label={countLabel(repoKeyCount, repoItemCount, repoSigningCount)}>{repoKeyCount + repoItemCount + repoSigningCount}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                if (isManuallyHidden) {
                                  setHiddenRepoIds((ids) => ids.filter((id) => id !== r.id));
                                } else {
                                  setHiddenRepoIds((ids) => ids.includes(r.id) ? ids : [...ids, r.id]);
                                  if (selectedRepoId === r.id) {
                                    setSelectedRepoId(null);
                                    setSelectedEnvId(null);
                                  }
                                  setScopeToast({
                                    message: `Hid ${r.name} from the scope tree (its keys remain active).`,
                                    undo: async () => {
                                      setHiddenRepoIds((ids) => ids.filter((id) => id !== r.id));
                                      setScopeToast({ message: `Restored ${r.name} to the scope tree.` });
                                    },
                                  });
                                }
                              }}
                              aria-label={isManuallyHidden ? `Unhide ${r.name}` : `Hide ${r.name} from tree`}
                              title={isManuallyHidden ? "Show in tree" : "Hide from tree"}
                              className={`flex items-center justify-center w-9 h-11 lg:h-auto lg:py-1.5 text-[#A3ACB6] hover:text-[#4BE277] shrink-0 transition-opacity ${
                                isManuallyHidden ? "opacity-100 lg:w-auto lg:px-1.5" : "lg:w-0 lg:min-w-0 lg:overflow-hidden lg:opacity-0 lg:group-hover/repo:w-[26px] lg:group-hover/repo:opacity-100 lg:focus-visible:w-[26px] lg:focus-visible:opacity-100"
                              }`}
                            >
                              {isManuallyHidden ? <Eye className="w-4 h-4 lg:w-3.5 lg:h-3.5" /> : <EyeOff className="w-4 h-4 lg:w-3.5 lg:h-3.5" />}
                            </button>
                            {repoKeyCount + repoItemCount + repoSigningCount === 0 && (
                              <button
                                type="button"
                                onClick={async () => {
                                  setErr("");
                                  try {
                                    await api(`/api/repos/${encodeURIComponent(r.id)}`, { method: "DELETE" });
                                    setHiddenRepoIds((ids) => ids.filter((id) => id !== r.id));
                                    if (selectedRepoId === r.id) {
                                      setSelectedRepoId(null);
                                      setSelectedEnvId(null);
                                    }
                                    setScopeToast({ message: `Removed the empty ${r.is_manual ? "folder" : "repository"} ${r.name}.` });
                                    await loadAll();
                                  } catch (ex) {
                                    setErr(ex instanceof Error ? ex.message : `Could not delete ${r.name}`);
                                  }
                                }}
                                aria-label={`Delete empty ${r.is_manual ? "folder" : "repository"} ${r.name}`}
                                title={r.is_manual ? "Delete empty folder" : "Delete empty repository"}
                                className="flex items-center justify-center w-9 h-11 lg:w-0 lg:min-w-0 lg:overflow-hidden lg:h-auto lg:py-1.5 text-[#A3ACB6] hover:text-[#FFB4AB] shrink-0 transition-opacity lg:opacity-0 lg:group-hover/repo:w-[26px] lg:group-hover/repo:opacity-100 lg:focus-visible:w-[26px] lg:focus-visible:opacity-100"
                              >
                                <Trash2 className="w-4 h-4 lg:w-3.5 lg:h-3.5" />
                              </button>
                            )}
                            <button type="button" onClick={() => { setAddingRepoOrgId(null); setAddingEnvRepoId(r.id); setNewScopeName(""); }} aria-label={`Add ${ownFolders ? "subfolder" : "environment"} to ${r.name}`} title={ownFolders ? "Add subfolder" : "Add environment"} className="flex items-center justify-center w-10 h-11 lg:w-auto lg:h-auto lg:p-1.5 text-[#A3ACB6] hover:text-[#4BE277] shrink-0"><Plus className="w-4 h-4 lg:w-3.5 lg:h-3.5" /></button>
                          </div>
                          {addingEnvRepoId === r.id && (
                            <form
                              onSubmit={(e) => { e.preventDefault(); void handleCreateEnv(r.id, newScopeName); }}
                              className="ml-4 my-1 flex items-center gap-1"
                            >
                              <input
                                autoFocus
                                aria-label={`New ${ownFolders ? "subfolder" : "environment"} name for ${r.name}`}
                                value={newScopeName}
                                onChange={(e) => setNewScopeName(e.target.value)}
                                placeholder={ownFolders ? "e.g. media" : "env (e.g. prod)"}
                                className="ui-input flex-1 px-2 py-1 text-xs font-mono"
                                required
                              />
                              <button type="submit" disabled={creatingScopeItem} className="ui-btn-primary px-2 py-1 text-[11px] disabled:opacity-50">{creatingScopeItem ? "Adding..." : "Add"}</button>
                              <button type="button" onClick={() => { setAddingEnvRepoId(null); setNewScopeName(""); }} className="ui-btn-secondary px-2 py-1 text-[11px]">Cancel</button>
                            </form>
                          )}
                          {rEnvs.map((ev) => {
                            const envCount = secrets.filter((s) => s.env_id === ev.id || (!s.env_id && secretIsAssignedToRepo(s, r.id, catalogueMap.get(s.service), r.org_id))).length + items.filter((item) => item.env_id === ev.id).length + signingKeys.filter((sk) => sk.env_id === ev.id).length;
                            return <button key={ev.id} type="button" aria-pressed={selectedOrgId === o.id && selectedEnvId === ev.id} onClick={() => { setSelectedOrgId(o.id); setSelectedRepoId(r.id); setSelectedEnvId(ev.id); setMobileScopeOpen(false); }} className={`ml-5 flex w-[calc(100%-1.25rem)] items-center gap-2 rounded min-h-[42px] lg:min-h-0 px-2.5 py-2 lg:py-1.5 text-left text-sm ${selectedOrgId === o.id && selectedEnvId === ev.id ? "bg-[#4BE277]/15 text-[#4BE277] font-medium" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}><span className="min-w-0 flex-1 truncate">↳ {ev.name}</span><span className="font-mono text-xs text-[#A3ACB6]">{envCount}</span></button>;
                          })}
                        </div>;
                      });
                      })()}
                    </div>
                    </div>
                  </li>;
                });
                })()}
              </ul>
              </div>
              </div>
              <div className="lg:hidden mt-auto pt-4 border-t border-[#29313A]/80 space-y-2.5">
                <div className="grid grid-cols-2 gap-2.5">
                  <button
                    type="button"
                    onClick={triggerGitHubSync}
                    disabled={ghSyncing}
                    className="w-full rounded-lg border border-[#29313A] bg-[#182028] hover:bg-[#222B33] text-[#4BE277] py-3 min-h-[44px] text-sm font-medium inline-flex items-center justify-center gap-2 transition disabled:opacity-60"
                  >
                    <RefreshCw className={`w-4 h-4 ${ghSyncing ? "animate-spin" : ""}`} />
                    {ghSyncing ? "Syncing..." : "Sync"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMobileScopeOpen(false)}
                    className="w-full rounded-lg border border-[#29313A] bg-[#182028] hover:bg-[#222B33] text-[#DAE3EE] py-3 min-h-[44px] text-sm font-medium transition"
                  >
                    Close Scopes
                  </button>
                </div>
              </div>
              </div>
            </ScopePanel>

            {/* Secrets Main Workspace */}
            <section className="min-w-0 p-3.5 sm:p-4 pb-24 md:pb-0 lg:p-8 lg:pb-0 w-full tall:flex-1 tall:min-h-0 flex flex-col">
              {/* Stays put: under the top bar on phones, above the list on larger screens. */}
              <div className="sticky top-[53px] z-20 -mx-3.5 -mt-3.5 flex min-w-0 shrink-0 items-center justify-between gap-2 border-b border-[#29313A] bg-[#0B141C]/95 px-3.5 py-2 backdrop-blur-xl sm:-mx-4 sm:-mt-4 sm:gap-4 sm:px-4 md:static md:m-0 md:border-0 md:bg-transparent md:p-0 md:backdrop-blur-none">
                <div className="min-w-0 space-y-1">
                  {/* Mobile & Tablet clickable scope switcher */}
                  <button
                    type="button"
                    onClick={() => {
                      setMobileScopeOpen(true);
                    }}
                    aria-expanded={mobileScopeOpen}
                    className="lg:hidden inline-flex max-w-full items-center gap-2 rounded-lg border border-[#29313A] bg-[#141C24] hover:bg-[#182028] px-3 min-h-[40px] text-left transition"
                  >
                    <FolderOpen className="w-4 h-4 shrink-0 text-[#4BE277]" />
                    <span className="sr-only">Switch scope: </span>
                    <span className="truncate font-headline text-base text-[#DAE3EE]">
                      {selectedRepoId
                        ? `${accountName(activeOrg)}/${activeRepo?.name ?? ""}${
                            selectedEnvId
                              ? ` · ${envs.find((e) => e.id === selectedEnvId)?.name ?? ""}`
                              : ""
                          }`
                        : `${accountName(activeOrg, "Vault")} · Everything`}
                    </span>
                    <ChevronDown className="w-4 h-4 shrink-0 text-[#A3ACB6]" />
                  </button>
                  {/* Desktop heading */}
                  <div className="hidden lg:flex flex-wrap items-center gap-2">
                    <h1 className="font-headline text-2xl text-[#DAE3EE]">
                      {selectedRepoId
                        ? `${accountName(activeOrg)}/${activeRepo?.name ?? ""}${
                            selectedEnvId
                              ? ` · ${envs.find((e) => e.id === selectedEnvId)?.name ?? ""}`
                              : ""
                          }`
                        : `${accountName(activeOrg, "Vault")} · Everything`}
                    </h1>
                    {selectedEnvId && (
                      <span className="font-mono text-xs px-2 py-0.5 rounded-sm bg-[#222B33] border border-[#29313A] text-[#A3ACB6]">
                        {activeOrg?.is_folders ? "Subfolder" : "Env"}
                      </span>
                    )}
                  </div>
                  <p className="hidden sm:block text-xs text-[#A3ACB6]">
                    Everything here is stored encrypted. Keys are added to requests on the server, so your tools never see them.
                  </p>
                  {visibleSecrets.length > 0 && <p className="hidden text-xs text-[#4BE277] lg:block">Hover or focus a key to locate it in the scope tree. Drag it to add or remove its repository assignment; repo-required keys must stay assigned somewhere.</p>}
                </div>
                <button
                  onClick={() => { setErr(""); setEditingSecretId(null); setAddOpen(true); }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#22C55E] hover:bg-[#4BE277] text-[#002B10] px-3.5 min-h-[40px] lg:min-h-0 lg:py-2 text-xs font-semibold transition duration-100 shrink-0"
                >
                  <Plus className="w-4 h-4" /> <span>Add</span>
                </button>
              </div>

              <div ref={vaultScrollRef} className="page-scroll mt-4 pb-6 space-y-4">
              {activeRepo?.github_missing_at && (
                <div role="status" className="glass-surface rounded-xl px-3.5 py-2.5 flex flex-wrap items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 shrink-0 text-[#FFB95F] mt-0.5" />
                  <p className="min-w-0 flex-1 basis-52 text-xs text-[#DAE3EE] leading-relaxed">
                    <span className="font-semibold text-[#FFB95F]">This is not on GitHub.</span>{" "}
                    Keep it as your own folder, or move everything out and it goes away by itself.
                  </p>
                  {activeRepo && <button type="button" onClick={() => void handleKeepRepo(activeRepo)} className="ui-btn-secondary ml-auto px-3 py-2 text-xs">Keep as my folder</button>}
                </div>
              )}

              {passkeyOffer && (
                <aside aria-label="Passkey tip" className="glass-surface rounded-xl px-3.5 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-2">
                  <Fingerprint aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
                  <p className="min-w-0 flex-1 basis-52 text-xs text-[#A3ACB6]">
                    <span className="block font-semibold text-[#DAE3EE]">Sign in faster next time</span>
                    A passkey uses your fingerprint, face or PIN. No password or code to type.
                  </p>
                  <div className="ml-auto flex items-center gap-2">
                    <button type="button" onClick={() => setPasskeyOffer(false)} className="ui-btn-secondary px-3 py-2 text-xs">Not now</button>
                    <button type="button" onClick={() => { setPasskeyOffer(false); openSettings("personal"); setPasskeyFormOpen(true); }} className="ui-btn-primary px-3 py-2 text-xs">Add a passkey</button>
                  </div>
                </aside>
              )}

              {showBanner && !passkeyOffer && (
                <aside className="glass-surface rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-7 h-7 rounded bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 text-[#4BE277]">
                      <Zap className="w-3.5 h-3.5" />
                    </div>
                    <div className="min-w-0 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="text-xs font-semibold text-[#DAE3EE] shrink-0">
                        Moving out of a secrets.md?
                      </span>
                      <span className="text-xs text-[#A3ACB6] truncate">
                        Move keys here, pair your device and rotate any exposed keys.
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    aria-label="Dismiss tip"
                    onClick={() => {
                      setShowBanner(false);
                      try { sessionStorage.setItem("nooops-vault-tip-dismissed", "1"); } catch { /* Keep the tip dismissible if storage is blocked. */ }
                    }}
                    className="inline-flex items-center justify-center w-8 h-8 rounded text-xs font-medium text-[#A3ACB6] hover:text-[#DAE3EE] hover:bg-[#222B33] shrink-0"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </aside>
              )}

              <div className="glass-surface rounded-xl">
              {addOpen && (
                <div tabIndex={-1} ref={addRowRef} className={`relative z-20 ${vaultEmpty ? "rounded-xl" : "rounded-t-xl border-b border-[#29313A]"} bg-[#101B23]`}>
          <div className="p-3.5 sm:p-4 space-y-3">
            <h2 className="font-semibold [overflow-wrap:anywhere]">{addTitle}</h2>
            <div role="group" aria-label="What to add" className="grid grid-cols-2 gap-1.5 p-1 rounded-lg glass-well text-xs sm:grid-cols-4 sm:max-w-lg">
              {([["key", "API key"], ["signing", "Signing key"], ["note", "Note"], ["file", "File"]] as const).map(([kind, label]) => (
                <button key={kind} type="button" aria-pressed={addKind === kind} onClick={() => { setErr(""); setAddKind(kind); }} className={`min-h-[36px] lg:min-h-0 py-1.5 rounded-md font-medium transition ${addKind === kind ? "bg-[#182028] text-[#DAE3EE]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"}`}>{label}</button>
              ))}
            </div>
            {sessionNotice}
            {addKind !== "key" && err && <div role="alert" className="text-sm text-[#FFB4AB]">{err}</div>}
            {addKind === "signing" && <SigningKeyForm place={{ org_id: selectedOrgId, repo_id: selectedRepoId, env_id: selectedEnvId }} checkSession={checkSession} onDraft={itemDraft} onCancel={() => { setAddOpen(false); setErr(""); }} onSaved={async () => { setAddOpen(false); await loadAll(); }} />}
            {(addKind === "note" || addKind === "file") && <ItemForm key={addKind} kind={addKind} place={{ org_id: selectedOrgId, repo_id: selectedRepoId, env_id: selectedEnvId }} checkSession={checkSession} onDraft={itemDraft} onCancel={() => { setAddOpen(false); setErr(""); }} onSaved={async () => { setAddOpen(false); await loadAll(); }} />}
          {addKind === "key" && <form onSubmit={handleAddSecret} className="space-y-3">
            {err && <div role="alert" className="text-sm text-[#FFB4AB]">{err}</div>}
            <ServiceFields draft={addDraft} catalogue={catalogue} catalogueMap={catalogueMap} newNickname={newNickname} setNewNickname={setNewNickname} newHighRisk={newHighRisk} setErr={setErr}/>
            <div>
                <label htmlFor="newValue" className="block text-xs text-[#A3ACB6] mb-1">API key / secret</label>
                <input id="newValue" placeholder="Paste your API key here" type="password" autoComplete="off" value={newValue} onChange={(e) => setNewValue(e.target.value)} aria-describedby="newValue-help" className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono" required />
                <KeyHelp id="newValue-help" service={catalogueMap.get(newService)} brandId={newService === "__custom__" ? addDraft.customBrandId : undefined} />
              </div>
            {newRequiresRepoScope && !selectedRepoId && !newShareAcrossRepos && <p className="text-xs text-[#FFB4AB]">This key needs a repository or folder. Pick one in the tree first, or tick “Use this same key in selected repositories and folders” below.</p>}
            <SecretOptions draft={addDraft} orgs={orgs} repos={repos} owner={selectedOrgId} risk={newHighRisk} setRisk={setNewHighRisk} rate={newRate} setRate={setNewRate}
              forceOpen={Boolean(newRequiresRepoScope && !selectedRepoId && !newShareAcrossRepos)}
              sharing={newShareAcrossRepos} ids={newShareRepoIds} setIds={setNewShareRepoIds}
              toggle={checked => { setNewShareAcrossRepos(checked); setNewShareRepoIds(checked && selectedRepoId ? [selectedRepoId] : []); }}
              actions={
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => { setAddOpen(false); serviceMenu.setOpen(false); setServiceFilter(""); setNewValue(""); setNewRate(""); setNewNickname(""); setNewHighRisk(false); setCustomIcon(""); setErr(""); }}
                disabled={savingSecret}
                className="px-3 py-1.5 rounded-lg border border-[#29313A] text-xs"
              >
                Cancel
              </button>
              <button disabled={savingSecret || !addDraft.canSaveService || !selectedOrgId || (newShareAcrossRepos && newShareRepoIds.length === 0) || (!newShareAcrossRepos && newRequiresRepoScope && !selectedRepoId)} className="disabled:opacity-50 px-4 py-1.5 rounded-lg bg-[#22C55E] hover:bg-[#4BE277] text-[#002B10] text-xs font-semibold">
                {savingSecret ? "Saving…" : "Save encrypted"}
              </button>
            </div>
              }/>
          </form>}
          </div>
                </div>
              )}
              <div role="region" aria-label="Vault" className={`${addOpen ? "rounded-b-xl" : "rounded-xl"} lg:overflow-x-clip`}>
                {vaultEmpty && !addOpen ? (
                  <p className="text-sm text-[#A3ACB6] py-12 px-4 text-center">
                    {!initialLoaded ? "Loading your vault..." : "Nothing here yet. Click \"Add\" to store a key, note or file."}
                  </p>
                ) : vaultEmpty ? null : (
                  <table aria-label="Vault" className="block w-full lg:table lg:table-fixed text-left border-collapse">
                    <colgroup className="hidden lg:table-column-group">
                      <col />
                      {showSecretScopeColumn && <col className={guideOpen ? "hidden 2xl:table-column w-[22%]" : "hidden xl:table-column w-[24%]"} />}
                      <col className={guideOpen ? "hidden 2xl:table-column w-[150px]" : "w-[150px]"} />
                      <col className={guideOpen ? "w-[250px]" : "w-[315px]"} />
                    </colgroup>
                    <thead className="hidden lg:table-header-group tall:sticky tall:top-0 tall:z-10 bg-[#182028] border-b border-[#29313A]">
                      <tr>
                        <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6] whitespace-nowrap">Name</th>
                        {showSecretScopeColumn && <th className={`px-4 py-2.5 text-xs font-medium text-[#A3ACB6] whitespace-nowrap hidden ${guideOpen ? "2xl:table-cell" : "xl:table-cell"}`}>Scope</th>}
                        <th className={`px-4 py-2.5 text-xs font-medium text-[#A3ACB6] whitespace-nowrap ${guideOpen ? "hidden 2xl:table-cell" : ""}`}>Contents</th>
                        <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6] text-right whitespace-nowrap">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="block lg:table-row-group divide-y divide-[#29313A]">
                      {visibleSecrets.map((s) => {
                        const svc = catalogueMap.get(s.service);
                        const serviceName = s.service === "cloudflare-rw" || svc?.name === "Cloudflare (Read/Write)" ? "Cloudflare" : svc?.name ?? s.service;
                        const sharedRepoIds = (() => { try { return JSON.parse(s.selected_repo_ids_json || "[]") as string[]; } catch { return []; } })();
                        const sharedRepoNames = sharedRepoIds.map((id) => { const repo = repos.find((item) => item.id === id); const owner = repo ? orgs.find((item) => item.id === repo.org_id) : null; return repo ? `${repo.org_id !== s.org_id && owner ? `${owner.slug}/` : ""}${repo.name}` : null; }).filter((name): name is string => Boolean(name));
                        const sharedOrgNames = selectedOrgsForSecret(s).map((id) => orgs.find((org) => org.id === id)?.slug).filter((name): name is string => Boolean(name));
                        const usedInNames = [...(s.org_visibility === "all" ? [`All ${s.org_slug} repositories`] : []), ...sharedOrgNames.map((name) => `All ${name} repositories`), ...sharedRepoNames];
                        const singleSharedRepo = sharedRepoIds.length === 1 ? repos.find((repo) => repo.id === sharedRepoIds[0]) : null;
                        const singleSharedRepoOrg = singleSharedRepo ? (orgs.find((org) => org.id === singleSharedRepo.org_id)?.slug ?? s.org_slug) : s.org_slug;
                        const ownerName = accountName(orgs.find((org) => org.id === s.org_id), s.org_slug);
                        const scopeStr = s.repo_name
                          ? [ownerName, s.repo_name, s.env_name].filter(Boolean).join("/")
                          : sharedOrgNames.length ? `${ownerName} · shared with ${sharedOrgNames.length} accounts` : sharedRepoIds.length > 1 ? `Shared with ${sharedRepoIds.length} repos` : singleSharedRepo ? `${singleSharedRepoOrg}/${singleSharedRepo.name}` : s.org_visibility === "all" ? `All repositories in ${ownerName}` : `No repositories assigned in ${ownerName}`;
                        const cliScope = s.repo_name
                          ? `${s.org_slug}/${s.repo_name}${s.env_name ? `/${s.env_name}` : ""}`
                          : singleSharedRepo
                            ? `${singleSharedRepoOrg}/${singleSharedRepo.name}`
                            : `${s.org_slug}/<repo>`;
                        const cliCmd = `nooops use ${cliScope} && nooops call ${s.service} GET /`;
                        const isHighRisk = Boolean(s.high_risk);
                        const requiresRepoScope = serviceRequiresRepoScope(svc, s.endpoints_json);
                        const entryScopeDescription = s.env_id
                          ? `Available only in ${s.env_name ?? "this environment"}`
                          : s.repo_id
                            ? `Available in ${s.repo_name ?? "this repository"} and its environments`
                            : selectedOrgsForSecret(s).length
                              ? `${s.org_visibility === "all" ? "Available across this account and " : "Available in all repositories in "}${selectedOrgsForSecret(s).map((id) => orgs.find((org) => org.id === id)?.slug).filter(Boolean).join(", ")}`
                            : sharedRepoIds.length === 1
                              ? `Available in ${singleSharedRepo?.name ?? "this repository"} and its environments`
                              : sharedRepoIds.length > 1
                                ? `One encrypted key used in ${sharedRepoIds.length} repositories`
                                : s.org_visibility === "all"
                                  ? "Available across this account"
                                  : requiresRepoScope ? "Repository assignment required" : "Not assigned to repositories";
                        const targetOrg = orgs.find((org) => org.id === moveScopeOrgId);
                        const targetRepo = repos.find((repo) => repo.id === moveScopeRepoId);
                        const targetEnv = envs.find((env) => env.id === moveScopeEnvId);
                        const destinationScope = moveScopeShareOpen ? `${moveScopeSelectedOrgIds.length} accounts · ${moveScopeSelectedRepoIds.length} repositories` : [targetOrg?.slug, targetRepo?.name, targetEnv?.name].filter(Boolean).join(" / ") || "Choose a scope";
                        const savedRepoIds = (() => { try { return JSON.parse(s.selected_repo_ids_json || "[]") as string[]; } catch { return []; } })();
                        const savedOrgIds = selectedOrgsForSecret(s);
                        const assignmentChanged = savedRepoIds.length !== moveScopeSelectedRepoIds.length || savedRepoIds.some((id) => !moveScopeSelectedRepoIds.includes(id)) || savedOrgIds.length !== moveScopeSelectedOrgIds.length || savedOrgIds.some((id) => !moveScopeSelectedOrgIds.includes(id));
                        const destinationChanged = moveScopeOrgVisibility !== s.org_visibility || moveScopeOrgId !== s.org_id || moveScopeRepoId !== s.repo_id || moveScopeEnvId !== s.env_id || assignmentChanged;
                        return (
                          <Fragment key={s.id}>
                          <tr
                            draggable={!editingSecretId && updatingDraggedSecretId !== s.id}
                            onDragStart={(event) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData("text/plain", s.id); setDraggingSecretId(s.id); setDragOverOrgId(null); setHighlightSecretId(s.id); }}
                            onDragEnd={() => { setDraggingSecretId(null); setDragOverRepoId(null); setDragOverOrgId(null); setDragExpandedOrgId(null); setHighlightSecretId(null); }}
                            onMouseEnter={() => setHighlightSecretId(s.id)}
                            onMouseLeave={() => setHighlightSecretId((current) => current === s.id ? null : current)}
                            onFocusCapture={() => setHighlightSecretId(s.id)}
                            onBlurCapture={(event) => { if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setHighlightSecretId(null); }}
                            title="Drag this key onto an account to assign all its repositories, or onto a repository for a specific assignment. Drop again to remove."
                            className={`block lg:table-row p-3 lg:p-0 space-y-2 lg:space-y-0 transition-[background-color] duration-100 ${
                              isHighRisk
                                ? "lg:cursor-grab bg-[#93000A]/10 hover:bg-[#93000A]/15 lg:active:cursor-grabbing"
                                : "lg:cursor-grab hover:bg-[#222B33]/70 lg:active:cursor-grabbing"
                            }`}
                          >
                            <td className="block lg:table-cell lg:px-4 lg:py-3.5">
                              <div className="flex items-center gap-2.5 lg:gap-3 min-w-0">
                                <div
                                  className={`w-8 h-8 rounded flex items-center justify-center shrink-0 border bg-[#182028] border-[#29313A] ${
                                    isHighRisk ? "text-[#FFB4AB]" : "text-[#4BE277]"
                                  }`}
                                >
                                  <ServiceBrandIcon serviceId={s.service} brandId={svc?.brand_id} brandName={svc?.name} customIcon={svc?.icon_data_url} className="h-full w-full" />
                                </div>
                                <div className="flex flex-col min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="text-sm font-semibold text-[#DAE3EE] truncate">
                                      {serviceName}
                                    </span>
                                    {isHighRisk && <span className="shrink-0 text-xs font-medium text-[#FFB4AB]">High risk</span>}
                                  </div>
                                  <span className="lg:hidden text-xs text-[#A3ACB6] truncate">
                                    {s.nickname || scopeStr}
                                  </span>
                                  {s.nickname && <span className="hidden lg:inline text-xs text-[#A3ACB6]">{s.nickname}</span>}
                                  {showSecretScopeColumn && <span className={`hidden lg:block text-xs text-[#A3ACB6] truncate ${guideOpen ? "2xl:hidden" : "xl:hidden"}`}>{scopeStr}</span>}
                                  {usedInNames.length > 1 && <span title={usedInNames.join(", ")} className={`hidden lg:inline truncate text-xs text-[#4BE277] ${guideOpen ? "max-w-[12rem] xl:max-w-[16rem]" : "max-w-[16rem] xl:max-w-[24rem]"}`}>Used in: {usedInNames.join(", ")}</span>}
                                  {(() => {
                                    const updatedMs = s.updated_at ? toEpochMs(s.updated_at) : null;
                                    const isAged = updatedMs !== null && Date.now() - updatedMs > 90 * 24 * 60 * 60 * 1000;
                                    const usedText = s.last_used_at
                                      ? `Used ${formatDateIntl(toEpochMs(s.last_used_at), unitSystem)}`
                                      : "Not called yet";
                                    return (
                                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
                                        <span id={`secret-used-${s.id}`} tabIndex={-1} className="text-[#A3ACB6] tabular-nums">{usedText}</span>
                                        {isAged && (
                                          <span className="rounded-md bg-[#222B33] px-1.5 py-0.5 font-mono text-[#FFB95F]">
                                            90d+ old
                                          </span>
                                        )}
                                        {Boolean(s.last_provider_401_at) && (
                                          <>
                                            <span className="rounded-md bg-[#222B33] px-1.5 py-0.5 font-medium text-[#FFB4AB]">
                                              Provider returned 401 - check or rotate key
                                            </span>
                                            <button
                                              type="button"
                                              disabled={clearingWarningId !== null}
                                              onClick={() => void handleClearKeyWarning(s.id)}
                                              aria-label={`Clear warning for ${s.service} in ${scopeStr}`}
                                              title="Hide this warning until the provider returns 401 again"
                                              className="h-7 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs text-[#DAE3EE] whitespace-nowrap disabled:opacity-50"
                                            >
                                              {clearingWarningId === s.id ? "Clearing..." : "Clear"}
                                            </button>
                                          </>
                                        )}
                                      </div>
                                    );
                                  })()}
                                </div>
                                {/* Mobile quick Edit + Delete tucked into top-right */}
                                <div className="flex lg:hidden items-center gap-1.5 shrink-0">
                                  <button type="button" onClick={() => startEditingSecret(s)} aria-expanded={editingSecretId === s.id} className="h-8 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs">{editingSecretId === s.id ? "Editing" : "Edit"}</button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      const opening = deleteSecretId !== s.id;
                                      setDeleteSecretId(opening ? s.id : null);
                                      setDeleteTotp("");
                                      setErr("");
                                      if (opening) { setRevealTarget(null); hideRevealedKey(Boolean(revealedValue)); setEditingSecretId(null); }
                                    }}
                                    aria-label={`Delete ${s.service} key in ${scopeStr}`}
                                    aria-expanded={deleteSecretId === s.id}
                                    title="Delete"
                                    className="w-8 h-8 rounded-lg bg-[#182028] border border-[#29313A] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6] inline-flex items-center justify-center"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </div>
                            </td>
                            {showSecretScopeColumn && <td className={`${guideOpen ? "hidden 2xl:table-cell" : "hidden xl:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] max-w-[180px] truncate`}>{scopeStr}</td>}
                            <td className={`${guideOpen ? "hidden 2xl:table-cell" : "hidden lg:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap`}>
                              •••••••• ({s.key_length})
                            </td>
                            <td className="block lg:table-cell lg:px-4 lg:py-3.5 whitespace-nowrap">
                              <div className="grid grid-cols-2 lg:flex items-center lg:justify-end gap-2 lg:gap-1.5">
                                <button type="button" onClick={() => startEditingSecret(s)} aria-expanded={editingSecretId === s.id} className="hidden lg:inline-flex h-7 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs items-center whitespace-nowrap shrink-0">{editingSecretId === s.id ? "Editing" : "Edit"}</button>
                                <CopyButton
                                  text={cliCmd}
                                  label={guideOpen ? "CLI" : "Copy CLI"}
                                  icon={<Terminal className="w-3.5 h-3.5 text-[#4BE277]" />}
                                  ariaLabel={`Copy CLI for ${s.service} in ${scopeStr}`}
                                  className="ui-btn-secondary h-9 lg:h-7 px-2.5 text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
                                />
                                <button
                                  aria-label={`Reveal Key for ${s.service} in ${scopeStr}`}
                                  type="button"
                                  onClick={() => {
                                    setErr("");
                                    setEditingSecretId(null);
                                    setReplacementValue("");
                                    hideRevealedKey(Boolean(revealedValue));
                                    setRevealTotp("");
                                    setRevealTarget((current) => current?.id === s.id ? null : s);
                                  }}
                                  className="h-9 lg:h-7 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
                                  aria-expanded={revealTarget?.id === s.id}
                                >
                                  <Eye className="w-3.5 h-3.5 text-[#FFB95F]" /> {revealTarget?.id === s.id ? "Hide" : guideOpen ? "Reveal" : "Reveal Key"}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    const opening = deleteSecretId !== s.id;
                                    setDeleteSecretId(opening ? s.id : null);
                                    setDeleteTotp("");
                                    setErr("");
                                    if (opening) { setRevealTarget(null); hideRevealedKey(Boolean(revealedValue)); setEditingSecretId(null); }
                                  }}
                                  aria-label={`Delete ${s.service} key in ${scopeStr}`}
                                  aria-expanded={deleteSecretId === s.id}
                                  title="Delete"
                                  className="hidden lg:inline-flex w-7 h-7 rounded-lg bg-[#182028] border border-[#29313A] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6] items-center justify-center shrink-0"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            </td>
                          </tr>
                          {editingSecretId === s.id && (() => {
                            const editStepUp = getSecretEditStepUp(s);
                            return (
                            <tr className="animate-row relative z-10 block lg:table-row bg-[#111B23]">
                              <td colSpan={secretColumnCount} className="block lg:table-cell px-3.5 sm:px-4 py-4 border-t border-[#29313A]">
                                <form onSubmit={(event) => void handleSaveSecretEdit(event, s)} className="space-y-4">
                                  <h3 className="font-semibold">Edit key</h3>
                                  {err && <div role="alert" className="text-sm text-[#FFB4AB]">{err}</div>}
                                  <ServiceFields prefix="edit-" draft={editDraft} catalogue={catalogue} catalogueMap={catalogueMap} newNickname={editNickname} setNewNickname={setEditNickname} newHighRisk={editHighRisk} setErr={setErr}/>
                                  {invalidEditScope && <p role="alert" className="text-xs text-[#FFB4AB]">Choose repositories in Advanced options for this access level.</p>}
                                  <label className="block text-xs text-[#A3ACB6]">Replace API key (optional)
                                    <input type="password" autoComplete="off" placeholder="Leave blank to keep the current key" value={replacementValue} onChange={e => setReplacementValue(e.target.value)} className="mt-1 w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm text-[#DAE3EE]"/>
                                  </label>
                                  {editStepUp.needsStepUp && (
                                    <div className="rounded-lg border border-[#FFB95F]/40 bg-[#FFB95F]/10 p-3 space-y-2">
                                      <p className="text-xs text-[#FFB95F]">
                                        {editStepUp.originChanged
                                          ? <>Destination host will change from <span className="font-mono">{editStepUp.oldOrigin}</span> to <span className="font-mono">{editStepUp.newOrigin}</span>. </>
                                          : editStepUp.serviceChanged
                                            ? <>Changing the service that receives this key requires confirmation. </>
                                          : editStepUp.keyReplaced && !editStepUp.accessExpanded && !editStepUp.rateWidened && !editStepUp.highRiskLowered && !editStepUp.scopeChanged && !editStepUp.newAccountGrant && !editStepUp.addedRepos
                                            ? <>Replacing a stored API key requires 2FA confirmation. </>
                                            : <>This change widens key access, replaces the key, or relaxes safety limits. </>}
                                        Enter your 6-digit authenticator code to confirm.
                                      </p>
                                      <input
                                        aria-label="6-digit authenticator code to confirm key replacement, destination, limit, or access change"
                                        autoComplete="one-time-code"
                                        value={editTotp}
                                        onChange={(e) => setEditTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                                        inputMode="numeric"
                                        placeholder="000 000"
                                        className="ui-code-input w-44 focus:border-[#FFB95F]"
                                        required
                                      />
                                    </div>
                                  )}
                                  <SecretOptions draft={editDraft} orgs={orgs} repos={repos} owner={moveScopeOrgId} risk={editHighRisk} setRisk={setEditHighRisk} rate={editRate} setRate={setEditRate}
                                    sharing={moveScopeShareOpen} ids={moveScopeSelectedRepoIds} setIds={setMoveScopeSelectedRepoIds}
                                    accounts={moveScopeOrgVisibility === "all" && !moveScopeRepoId && !serviceRequiresRepoScope(svc,s.endpoints_json) ? [...new Set([...moveScopeSelectedOrgIds, moveScopeOrgId])] : moveScopeSelectedOrgIds}
                                    setAccounts={ids => { setMoveScopeOrgVisibility("selected"); setMoveScopeSelectedOrgIds(ids); }}
                                    toggle={checked => {
                                      setMoveScopeOpen(false);
                                      setMoveScopeShareOpen(checked);
                                      if (checked) {
                                        setMoveScopeSelectedRepoIds(moveScopeRepoId ? [moveScopeRepoId] : []);
                                        setMoveScopeSelectedOrgIds([]);
                                        setMoveScopeOrgVisibility("selected");
                                        setMoveScopeRepoId(null);
                                        setMoveScopeEnvId(null);
                                      } else {
                                        setMoveScopeOrgId(s.org_id);
                                        setMoveScopeRepoId(s.repo_id);
                                        setMoveScopeEnvId(s.env_id);
                                        setMoveScopeSelectedRepoIds([]);
                                        setMoveScopeSelectedOrgIds([]);
                                        setMoveScopeOrgVisibility(savedOrgIds.length || savedRepoIds.length ? "selected" : s.org_visibility);
                                        setMoveScopeOpen(true);
                                      }
                                    }}
                                    actions={
                                  <div className="flex justify-end gap-2"><button type="button" onClick={() => { setEditingSecretId(null); setReplacementValue(""); setEditTotp(""); }} className="rounded-lg border border-[#29313A] px-3 py-2 text-xs text-[#A3ACB6] hover:text-[#DAE3EE]">Cancel</button><button type="submit" disabled={savingSecretEdit || !editDraft.canSaveService || invalidEditScope || (editStepUp.needsStepUp && editTotp.length !== 6) || (!moveScopeShareOpen && !moveScopeRepoId && moveScopeOrgVisibility === "selected" && destinationChanged) || (editNeedsRepo && !moveScopeRepoId && moveScopeSelectedRepoIds.length === 0 && moveScopeSelectedOrgIds.length === 0) || (moveScopeShareOpen && moveScopeSelectedRepoIds.length === 0 && moveScopeSelectedOrgIds.length === 0)} className="rounded-lg bg-[#22C55E] px-4 py-2 text-xs font-semibold text-[#002B10] hover:bg-[#4BE277] disabled:opacity-50">{savingSecretEdit ? "Saving…" : moveScopeShareOpen ? `Save ${moveScopeSelectedOrgIds.length + moveScopeSelectedRepoIds.length} assignments` : destinationChanged ? "Move & save" : "Save changes"}</button></div>
                                    }>
                                    {!moveScopeShareOpen && (
                                  <div className="rounded-lg border border-[#29313A] bg-[#0B141C]/70">
                                    <button type="button" aria-expanded={moveScopeOpen} onClick={() => setMoveScopeOpen((open) => !open)} className="flex min-h-11 w-full items-center gap-3 px-3 text-left hover:bg-[#141C24]"><span className="text-xs font-medium text-[#DAE3EE]">Scope</span><span className="min-w-0 flex-1 truncate font-mono text-xs text-[#A3ACB6]">{destinationScope}</span><span className="text-xs text-[#4BE277]">{destinationChanged ? "Changed" : "Move"}</span><ChevronDown className={`h-4 w-4 text-[#A3ACB6] transition-transform ${moveScopeOpen ? "rotate-180" : ""}`}/></button>
                                    {moveScopeOpen && <div className="scope-tree-scroll max-h-72 overflow-y-auto border-t border-[#29313A] p-3 space-y-3" role="region" aria-label="Choose destination scope">
                                      {orgs.map((org) => <div key={org.id} className="space-y-1.5">
                                        <div className="text-xs font-semibold text-[#DAE3EE]">{accountName(org)}</div>
                                        {!editNeedsRepo && <button type="button" aria-pressed={moveScopeOrgId === org.id && !moveScopeRepoId && !moveScopeShareOpen} onClick={() => { setMoveScopeOrgId(org.id); setMoveScopeRepoId(null); setMoveScopeEnvId(null); setMoveScopeSelectedRepoIds([]); setMoveScopeSelectedOrgIds([]); setMoveScopeOrgVisibility("all"); setMoveScopeShareOpen(false); }} className={`ml-2 flex min-h-9 w-[calc(100%-0.5rem)] items-center rounded-md px-2.5 text-left text-xs ${moveScopeOrgId === org.id && !moveScopeRepoId && !moveScopeShareOpen ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#A3ACB6] hover:bg-[#182028]"}`}>{org.is_folders ? "All my folders" : `All repositories in ${org.slug}`}</button>}
                                        {!(moveScopeShareOpen && moveScopeOrgId === org.id) && repos.filter((repo) => repo.org_id === org.id).map((repo) => <div key={repo.id} className="ml-3 border-l border-[#29313A] pl-2">
                                          <button type="button" aria-pressed={moveScopeOrgId === org.id && moveScopeRepoId === repo.id && !moveScopeEnvId} onClick={() => { setMoveScopeOrgId(org.id); setMoveScopeRepoId(repo.id); setMoveScopeEnvId(null); setMoveScopeSelectedRepoIds([]); setMoveScopeSelectedOrgIds([]); setMoveScopeOrgVisibility("selected"); setMoveScopeShareOpen(false); }} className={`flex min-h-9 w-full items-center rounded-md px-2.5 text-left text-xs font-mono ${moveScopeOrgId === org.id && moveScopeRepoId === repo.id && !moveScopeEnvId ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#A3ACB6] hover:bg-[#182028]"}`}>{repo.name} <span className="ml-auto font-sans text-[10px] text-[#A3ACB6]">{org.is_folders ? "Folder + subfolders" : "Repository + environments"}</span></button>
                                          {envs.filter((env) => env.repo_id === repo.id).map((env) => <button key={env.id} type="button" aria-pressed={moveScopeOrgId === org.id && moveScopeRepoId === repo.id && moveScopeEnvId === env.id} onClick={() => { setMoveScopeOrgId(org.id); setMoveScopeRepoId(repo.id); setMoveScopeEnvId(env.id); setMoveScopeSelectedRepoIds([]); setMoveScopeSelectedOrgIds([]); setMoveScopeOrgVisibility("selected"); setMoveScopeShareOpen(false); }} className={`ml-4 flex min-h-8 w-[calc(100%-1rem)] items-center rounded-md px-2.5 text-left text-xs font-mono ${moveScopeOrgId === org.id && moveScopeRepoId === repo.id && moveScopeEnvId === env.id ? "bg-[#4BE277]/15 text-[#4BE277]" : "text-[#A3ACB6] hover:bg-[#182028]"}`}>↳ {env.name} <span className="ml-auto font-sans text-[10px] text-[#A3ACB6]">{org.is_folders ? "Subfolder only" : "Environment only"}</span></button>)}
                                        </div>)}
                                      </div>)}
                                    </div>}
                                  </div>
                                    )}
                                  </SecretOptions>
                                </form>
                                {(/^(openai|anthropic|deepseek|openrouter)$/.test(s.service) || s.service.startsWith("custom-")) && <InferenceBudget key={s.id} id={s.id} />}
                              </td>
                            </tr>
                            );
                          })()}
                          {isDesktop && revealTarget?.id === s.id && (
                            <tr className="hidden lg:table-row bg-[#0B141C]/60">
                              <td colSpan={secretColumnCount} className="border-t border-[#29313A] px-4 py-2.5">
                                {renderInlineRevealBar(serviceName)}
                              </td>
                            </tr>
                          )}
                          {deleteSecretId === s.id && (
                            <tr className="block lg:table-row bg-[#111B23]">
                              <td colSpan={secretColumnCount} className="block lg:table-cell border-t border-[#FFB4AB]/20 px-3.5 sm:px-4 py-3">
                                <form onSubmit={(event) => void handleDeleteSecret(event, s.id)} className="flex flex-wrap items-end gap-3 rounded-lg border border-[#FFB4AB]/25 bg-[#1A1519] p-4">
                                  <div className="min-w-0 flex-1">
                                    <h3 className="text-sm font-semibold text-[#FFDAD6]">Delete {serviceName} key?</h3>
                                    <p className="mt-1 text-xs text-[#FFB4AB]">This removes the vault entry and its assignments. The key stays valid at the provider until revoked.</p>
                                    {err && <p role="alert" className="mt-2 text-xs text-[#FFB4AB]">{err}</p>}
                                  </div>
                                  <label className="w-full sm:w-44 text-xs text-[#A3ACB6]">Authenticator code
                                    <input
                                      aria-label="6-digit authenticator code to delete key"
                                      autoComplete="one-time-code"
                                      inputMode="numeric"
                                      pattern="[0-9]{6}"
                                      maxLength={6}
                                      value={deleteTotp}
                                      onChange={(event) => setDeleteTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
                                      placeholder="000 000"
                                      className="ui-code-input mt-1 w-full focus:border-[#FFB4AB]"
                                      required
                                    />
                                  </label>
                                  <div className="flex w-full justify-end gap-2 sm:w-auto">
                                    <button type="button" onClick={() => { setDeleteSecretId(null); setDeleteTotp(""); setErr(""); }} className="rounded-lg border border-[#29313A] px-3 py-2 text-xs text-[#A3ACB6] hover:text-[#DAE3EE]">Cancel</button>
                                    <button type="submit" disabled={deletingSecret || deleteTotp.length !== 6} className="rounded-lg border border-[#FFB4AB]/50 bg-[#93000A] px-3 py-2 text-xs font-semibold text-white hover:bg-[#B3261E] disabled:opacity-50">{deletingSecret ? "Deleting…" : "Delete key"}</button>
                                  </div>
                                </form>
                              </td>
                            </tr>
                          )}
                          </Fragment>
                        );
                      })}
                      {visibleItems.map((item) => (
                        <ItemRow key={item.id} item={item} where={itemWhere(item)} showWhere={showSecretScopeColumn} tight={guideOpen} columns={secretColumnCount} units={unitSystem} places={itemPlaces} sessionNotice={sessionNotice} checkSession={checkSession} onDraft={itemDraft} onOpened={() => { revealedKeyInSessionRef.current = true; }} onChanged={loadAll} />
                      ))}
                      {visibleSigningKeys.map((sk) => (
                        <SigningKeyRow key={sk.id} item={sk} where={itemWhere({ org_id: sk.org_id, repo_id: sk.repo_id, env_id: sk.env_id } as VaultItem)} showWhere={showSecretScopeColumn} tight={guideOpen} columns={secretColumnCount} units={unitSystem} places={itemPlaces} sessionNotice={sessionNotice} checkSession={checkSession} onDraft={itemDraft} onChanged={loadAll} />
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              </div>
              </div>
            </section>
          </div>
        ); })()}

        {tab === "settings" && (
          <div key="settings" className="animate-view flex-1 min-h-0 md:overflow-y-auto tall:overflow-hidden flex flex-col lg:grid" style={{ gridTemplateColumns: `${sidebarWidth}px minmax(0, 1fr)` }}>
            <ScopePanel open={false} close={() => {}} width={sidebarWidth} setWidth={setSidebarWidth} footer={
              <div className="rounded-lg border border-[#29313A] bg-[#141C24]/80 px-3 py-2 flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="w-2 h-2 rounded-full bg-[#4BE277] shrink-0" />
                  <span className="font-mono text-[#DAE3EE] truncate">{status.username}</span>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  aria-label="Sign out"
                  className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#FFB4AB]"
                >
                  <LogOut className="w-4 h-4" />
                </button>
              </div>
            }>
              <div className="space-y-3">
                  <PageMenu name="Settings" groups={settingsPages} current={settingsSection} onSelect={openSettings} />
                </div>
            </ScopePanel>
            <section className="min-w-0 p-3.5 sm:p-4 pt-[4.5rem] pb-24 md:pt-4 md:pb-0 lg:p-8 lg:pb-0 w-full tall:flex-1 tall:min-h-0 flex flex-col">
              <div className="shrink-0">
                <PageTitle groups={settingsPages} current={settingsSection} />
                <PagePicker name="Settings" groups={settingsPages} current={settingsSection} onSelect={openSettings} />
              </div>
              <div key={settingsSection} className="animate-view page-scroll mt-4 pb-6 space-y-6">
              {privacyMsg && (
                <div role="status" className="rounded-lg bg-[#22C55E]/15 border border-[#4BE277]/40 px-4 py-2.5 text-xs text-[#4BE277]">
                  {privacyMsg}
                </div>
              )}
              <SettingsColumns>
              {settingsSection === "personal" && (
                <>
                  <SettingsCard id="sign-in-settings-title" title="Sign-in" about="What you use to get in.">
                    <SettingRow title="Email" value={status.username} about="You sign in with this, and security alerts go here." action={<button type="button" aria-expanded={changeEmailOpen} onClick={() => toggleSignInForm("email")} className="ui-btn-secondary px-3 py-2 text-xs">{changeEmailOpen ? "Cancel" : "Change"}<span className="sr-only"> email</span></button>}>
                {changeEmailOpen && (
                  pendingEmailConfirmEndpoint ? (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (savingEmail || changeEmailVerifyCode.length !== 6) return;
                        setSavingEmail(true);
                        setErr("");
                        setPrivacyMsg("");
                        try {
                          let confirmRes: { username?: string; email?: string };
                          try {
                            confirmRes = await api<{ username?: string; email?: string }>(pendingEmailConfirmEndpoint, {
                              method: "POST",
                              body: JSON.stringify({ code: changeEmailVerifyCode }),
                            });
                          } catch (firstErr) {
                            if (firstErr instanceof ApiError && firstErr.status === 404 && pendingEmailConfirmEndpoint === "/api/account/email/confirm") {
                              confirmRes = await api<{ username?: string; email?: string }>("/api/account/change-email/confirm", {
                                method: "POST",
                                body: JSON.stringify({ code: changeEmailVerifyCode }),
                              });
                            } else {
                              throw firstErr;
                            }
                          }
                          const updatedEmail = confirmRes.username ?? confirmRes.email ?? newEmailInput.trim().toLowerCase();
                          setStatus((prev) => (prev ? { ...prev, username: updatedEmail } : prev));
                          setPendingEmailConfirmEndpoint(null);
                          setChangeEmailVerifyCode("");
                          setChangeEmailOpen(false);
                          setPrivacyMsg(`Sign-in email updated to ${updatedEmail}.`);
                          await loadAll();
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Could not verify email code");
                        } finally {
                          setSavingEmail(false);
                        }
                      }}
                      className="glass-well rounded-xl p-3.5 space-y-3"
                    >
                      <p className="text-xs text-[#A3ACB6]">
                        Enter the 6-digit verification code sent to <span className="font-mono text-[#4BE277]">{newEmailInput}</span> to finish updating your sign-in email.
                      </p>
                      <div className="flex flex-wrap items-end justify-between gap-3">
                        <label className="block text-xs text-[#A3ACB6]">6-digit verification code
                          <input
                            autoComplete="one-time-code"
                            value={changeEmailVerifyCode}
                            onChange={(e) => setChangeEmailVerifyCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                            inputMode="numeric"
                            placeholder="000 000"
                            className="ui-code-input mt-1 block w-40"
                            required
                          />
                        </label>
                        <button type="submit" disabled={savingEmail || changeEmailVerifyCode.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
                          {savingEmail ? "Confirming…" : "Confirm"}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        setSavingEmail(true);
                        setErr("");
                        setPrivacyMsg("");
                        try {
                          let res: { username?: string; pending_verification?: boolean };
                          let confirmPath = "/api/account/email/confirm";
                          try {
                            res = await api<{ username?: string; pending_verification?: boolean }>("/api/account/change-email", {
                              method: "POST",
                              body: JSON.stringify({
                                new_email: newEmailInput,
                                email: newEmailInput,
                                password: changeEmailPass,
                                totp_code: changeEmailTotp,
                              }),
                            });
                          } catch (firstErr) {
                            if (firstErr instanceof ApiError && firstErr.status === 404) {
                              res = await api<{ username?: string; pending_verification?: boolean }>("/api/account/email", {
                                method: "POST",
                                body: JSON.stringify({
                                  email: newEmailInput,
                                  new_email: newEmailInput,
                                  password: changeEmailPass,
                                  totp_code: changeEmailTotp,
                                }),
                              });
                              confirmPath = "/api/account/email/confirm";
                            } else {
                              throw firstErr;
                            }
                          }
                          setChangeEmailPass("");
                          setChangeEmailTotp("");
                          if (res.pending_verification) {
                            setPendingEmailConfirmEndpoint(confirmPath);
                            setChangeEmailVerifyCode("");
                            return;
                          }
                          const nextUser = res.username ?? newEmailInput.trim().toLowerCase();
                          setStatus((prev) => (prev ? { ...prev, username: nextUser } : prev));
                          setChangeEmailOpen(false);
                          setPrivacyMsg(`Sign-in email updated to ${nextUser}.`);
                          await loadAll();
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Could not update email");
                        } finally {
                          setSavingEmail(false);
                        }
                      }}
                      className="glass-well rounded-xl p-3.5 space-y-3"
                    >
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <label className="block text-xs text-[#A3ACB6]">New sign-in email
                          <input type="email" value={newEmailInput} onChange={(e) => setNewEmailInput(e.target.value)} placeholder="you@example.com" className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                        </label>
                        <label className="block text-xs text-[#A3ACB6]">Current password
                          <input type="password" value={changeEmailPass} onChange={(e) => setChangeEmailPass(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                        </label>
                      </div>
                      <div className="flex flex-wrap items-end justify-between gap-3 border-t border-[#29313A] pt-3">
                        <label className="block text-xs text-[#A3ACB6]">6-digit authenticator code
                          <input
                            value={changeEmailTotp}
                            onChange={(e) => setChangeEmailTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                            inputMode="numeric"
                            placeholder="000 000"
                            className="ui-code-input mt-1 block w-40"
                            required
                          />
                        </label>
                        <button type="submit" disabled={savingEmail || changeEmailTotp.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
                          {savingEmail ? "Updating…" : "Update email"}
                        </button>
                      </div>
                    </form>
                  )
                )}
                    </SettingRow>
                    <SettingRow title="Password" about="Changing it needs your authenticator code." action={<button type="button" aria-expanded={changePwOpen} onClick={() => toggleSignInForm("password")} className="ui-btn-secondary px-3 py-2 text-xs">{changePwOpen ? "Cancel" : "Change"}<span className="sr-only"> password</span></button>}>
                {changePwOpen && (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      setSavingPw(true);
                      setErr("");
                      setPrivacyMsg("");
                      try {
                        await api("/api/account/password", {
                          method: "POST",
                          body: JSON.stringify({
                            current_password: currPw,
                            new_password: newPw,
                            totp_code: changePwTotp,
                          }),
                        });
                        setChangePwOpen(false);
                        setCurrPw("");
                        setNewPw("");
                        setChangePwTotp("");
                        setPrivacyMsg("Password updated.");
                      } catch (ex) {
                        setErr(ex instanceof Error ? ex.message : "Could not update password");
                      } finally {
                        setSavingPw(false);
                      }
                    }}
                    className="glass-well rounded-xl p-3.5 space-y-3"
                  >
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="block text-xs text-[#A3ACB6]">Current password
                        <input type="password" value={currPw} onChange={(e) => setCurrPw(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                      </label>
                      <label className="block text-xs text-[#A3ACB6]">New password
                        <input type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                      </label>
                    </div>
                    {newPw && <PasswordStrength password={newPw} username={status.username ?? ""} />}
                    <div className="flex flex-wrap items-end justify-between gap-3">
                      <label className="block text-xs text-[#A3ACB6]">6-digit authenticator code
                        <input
                          value={changePwTotp}
                          onChange={(e) => setChangePwTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                          autoComplete="one-time-code"
                          inputMode="numeric"
                          placeholder="000 000"
                          className="ui-code-input mt-1 block w-44"
                          required
                        />
                      </label>
                    </div>
                    <div className="flex justify-end border-t border-[#29313A] pt-3">
                      <button type="submit" disabled={savingPw || !currPw || !evaluatePassword(newPw, status.username ?? "").valid || changePwTotp.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
                        {savingPw ? "Updating…" : "Update password"}
                      </button>
                    </div>
                  </form>
                )}
                    </SettingRow>
                    <LoginPasskeys open={passkeyFormOpen} onToggle={() => toggleSignInForm("passkey")} units={unitSystem} />
                    <SettingRow title="Authenticator app" about="Gives you the 6-digit codes. New or lost phone? Move it here." action={<button type="button" aria-expanded={authenticatorOpen} onClick={() => toggleSignInForm("authenticator")} className="ui-btn-secondary px-3 py-2 text-xs">{authenticatorOpen ? "Cancel" : "Change"}<span className="sr-only"> authenticator app</span></button>}>
                      {authenticatorOpen && (!resetTotpInfo ? (
                        <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (resetTotpBusy) return;
                        setResetTotpBusy(true);
                        setErr("");
                        setPrivacyMsg("");
                        try {
                          const res = await api<{ totp_secret: string; otpauth_uri: string }>(
                            "/api/account/totp/reset",
                            {
                              method: "POST",
                              body: JSON.stringify({
                                password: resetTotpPass,
                                ...(resetTotpUseRecovery
                                  ? { recovery_code: resetTotpCode.trim() }
                                  : { totp_code: resetTotpCode }),
                              }),
                            },
                          );
                          setResetTotpInfo(res);
                          setResetTotpPass("");
                          setResetTotpCode("");
                          setResetTotpUseRecovery(false);
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Failed to reset TOTP");
                        } finally {
                          setResetTotpBusy(false);
                        }
                      }}
                          autoComplete="off"
                          className="glass-well space-y-3 rounded-xl p-3.5"
                        >
                          <p className="text-xs text-[#A3ACB6]">First, show that it is you. Your current app keeps working until the new one is confirmed.</p>
                          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                            <label className="block text-xs text-[#A3ACB6]">Current password
                              <input type="password" autoComplete="off" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" name="authenticator-reset-password" value={resetTotpPass} onChange={(e) => setResetTotpPass(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                            </label>
                            <div className="space-y-1.5">
                              {resetTotpUseRecovery ? (
                                <label className="block text-xs text-[#A3ACB6]">Recovery code
                                  <input autoComplete="off" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" value={resetTotpCode} onChange={(e) => setResetTotpCode(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 font-mono text-sm" required />
                                </label>
                              ) : (
                                <label className="block text-xs text-[#A3ACB6]">Code from your current app
                                  <input autoComplete="one-time-code" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" inputMode="numeric" value={resetTotpCode} onChange={(e) => setResetTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000 000" className="ui-code-input mt-1 block w-40" required />
                                </label>
                              )}
                              <button type="button" onClick={() => { setResetTotpUseRecovery(!resetTotpUseRecovery); setResetTotpCode(""); }} className="min-h-6 text-xs text-[#DAE3EE] underline">
                                {resetTotpUseRecovery ? "Use a code from my app" : "Lost your phone? Use a recovery code"}
                              </button>
                            </div>
                          </div>
                          <div className="flex justify-end border-t border-[#29313A] pt-3">
                            <button type="submit" disabled={resetTotpBusy || !resetTotpPass || (resetTotpUseRecovery ? !resetTotpCode.trim() : resetTotpCode.length !== 6)} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">{resetTotpBusy ? "Checking…" : "Continue"}</button>
                          </div>
                        </form>
                      ) : (
                        <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (resetTotpBusy || resetTotpConfirm.length !== 6) return;
                        setResetTotpBusy(true);
                        setErr("");
                        try {
                          await api("/api/account/totp/confirm", {
                            method: "POST",
                            body: JSON.stringify({ code: resetTotpConfirm }),
                          });
                          setResetTotpInfo(null);
                          setResetTotpConfirm("");
                          setPrivacyMsg("Your new authenticator works now. The old one no longer does.");
                          setAuthenticatorOpen(false);
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Invalid TOTP code");
                        } finally {
                          setResetTotpBusy(false);
                        }
                      }}
                          autoComplete="off"
                          className="flex flex-col items-center gap-5 pt-1 sm:flex-row sm:items-start sm:gap-6"
                        >
                          <div className="shrink-0"><QrCode value={resetTotpInfo.otpauth_uri} size={176} /></div>
                          <ol className="w-full min-w-0 flex-1 space-y-4 text-sm text-[#DAE3EE]">
                            <li>
                              <p><span className="text-[#4BE277]">1.</span> Open your authenticator app and scan the code.</p>
                              <details className="mt-1.5 text-xs text-[#A3ACB6]">
                                <summary className="min-h-6 cursor-pointer text-[#DAE3EE] underline">Cannot scan it?</summary>
                                <p className="mt-2">Add this setup key in the app by hand. Do not share it with anyone.</p>
                                <div className="mt-2 flex flex-wrap items-center gap-2">
                                  <span className="select-all break-all font-mono text-sm text-[#DAE3EE]">{resetTotpInfo.totp_secret.replace(/(.{4})(?=.)/g, "$1 ")}</span>
                                  <CopyButton text={resetTotpInfo.totp_secret} sensitive ariaLabel="Copy setup key" className="ui-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-2.5 py-1.5 text-xs" />
                                </div>
                              </details>
                            </li>
                            <li>
                              <label className="block"><span className="text-[#4BE277]">2.</span> Type the 6-digit code it shows.
                                <input autoComplete="one-time-code" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" value={resetTotpConfirm} onChange={(e) => setResetTotpConfirm(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" placeholder="000 000" className="ui-code-input mt-2 block w-40" required />
                              </label>
                            </li>
                            <li className="list-none">
                              <button type="submit" disabled={resetTotpBusy || resetTotpConfirm.length !== 6} className="ui-btn-primary w-full px-4 py-2.5 text-xs disabled:opacity-50 sm:w-auto">{resetTotpBusy ? "Checking…" : "Use this authenticator"}</button>
                            </li>
                          </ol>
                        </form>
                      ))}
                    </SettingRow>
                  </SettingsCard>
                  <SettingsCard id="lost-access-title" title="If you lose access" about="Set up the recovery email and codes now. They are your way back in.">
                    <SettingRow title="Recovery email" value={recoveryEmail ?? <span className="text-[#A3ACB6]">Not set</span>} about="Password-reset links go here." action={<button type="button" aria-expanded={recoveryEmailOpen} onClick={() => toggleSignInForm("recovery")} className="ui-btn-secondary px-3 py-2 text-xs">{recoveryEmailOpen ? "Cancel" : "Change"}<span className="sr-only"> recovery email</span></button>}>
                {recoveryEmailOpen && (
                  pendingRecoveryConfirmEndpoint ? (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (savingRecoveryEmail || recoveryEmailVerifyCode.length !== 6) return;
                        setSavingRecoveryEmail(true);
                        setErr("");
                        setPrivacyMsg("");
                        try {
                          let confirmRes: { recovery_email?: string | null; email?: string | null };
                          try {
                            confirmRes = await api<{ recovery_email?: string | null; email?: string | null }>(
                              pendingRecoveryConfirmEndpoint,
                              {
                                method: "POST",
                                body: JSON.stringify({ code: recoveryEmailVerifyCode }),
                              },
                            );
                          } catch (firstErr) {
                            if (
                              firstErr instanceof ApiError &&
                              firstErr.status === 404 &&
                              pendingRecoveryConfirmEndpoint === "/api/account/recovery-email/confirm"
                            ) {
                              confirmRes = await api<{ recovery_email?: string | null; email?: string | null }>(
                                "/api/account/email/confirm",
                                {
                                  method: "POST",
                                  body: JSON.stringify({ code: recoveryEmailVerifyCode }),
                                },
                              );
                            } else {
                              throw firstErr;
                            }
                          }
                          const nextRec = confirmRes.recovery_email ?? confirmRes.email ?? (recoveryEmailInput.trim().toLowerCase() || null);
                          setRecoveryEmail(nextRec);
                          setPendingRecoveryConfirmEndpoint(null);
                          setRecoveryEmailVerifyCode("");
                          setRecoveryEmailOpen(false);
                          setPrivacyMsg(nextRec ? `Recovery email updated to ${nextRec}.` : "Recovery email cleared.");
                          await loadAll();
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Could not verify recovery email code");
                        } finally {
                          setSavingRecoveryEmail(false);
                        }
                      }}
                      className="glass-well rounded-xl p-3.5 space-y-3"
                    >
                      <p className="text-xs text-[#A3ACB6]">
                        Enter the 6-digit verification code sent to <span className="font-mono text-[#4BE277]">{recoveryEmailInput}</span> to confirm your recovery email.
                      </p>
                      <div className="flex flex-wrap items-end justify-between gap-3">
                        <label className="block text-xs text-[#A3ACB6]">6-digit verification code
                          <input
                            autoComplete="one-time-code"
                            value={recoveryEmailVerifyCode}
                            onChange={(e) => setRecoveryEmailVerifyCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                            inputMode="numeric"
                            placeholder="000 000"
                            className="ui-code-input mt-1 block w-40"
                            required
                          />
                        </label>
                        <button type="submit" disabled={savingRecoveryEmail || recoveryEmailVerifyCode.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
                          {savingRecoveryEmail ? "Confirming…" : "Confirm"}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        setSavingRecoveryEmail(true);
                        setErr("");
                        setPrivacyMsg("");
                        try {
                          let res: { recovery_email?: string | null; pending_verification?: boolean };
                          let confirmPath = "/api/account/recovery-email/confirm";
                          try {
                            res = await api<{ recovery_email?: string | null; pending_verification?: boolean }>(
                              "/api/account/recovery-email",
                              {
                                method: "POST",
                                body: JSON.stringify({
                                  email: recoveryEmailInput.trim(),
                                  recovery_email: recoveryEmailInput.trim(),
                                  password: recoveryEmailPass,
                                  totp_code: recoveryEmailTotp,
                                }),
                              },
                            );
                          } catch (firstErr) {
                            if (firstErr instanceof ApiError && firstErr.status === 404) {
                              res = await api<{ recovery_email?: string | null; pending_verification?: boolean }>(
                                "/api/account/email",
                                {
                                  method: "POST",
                                  body: JSON.stringify({
                                    email: recoveryEmailInput.trim(),
                                    password: recoveryEmailPass,
                                    totp_code: recoveryEmailTotp,
                                  }),
                                },
                              );
                              confirmPath = "/api/account/email/confirm";
                            } else {
                              throw firstErr;
                            }
                          }
                          setRecoveryEmailPass("");
                          setRecoveryEmailTotp("");
                          if (res.pending_verification) {
                            setPendingRecoveryConfirmEndpoint(confirmPath);
                            setRecoveryEmailVerifyCode("");
                            return;
                          }
                          const nextRec = res.recovery_email !== undefined ? res.recovery_email : (recoveryEmailInput.trim().toLowerCase() || null);
                          setRecoveryEmail(nextRec);
                          setRecoveryEmailOpen(false);
                          setPrivacyMsg(nextRec ? `Recovery email updated to ${nextRec}.` : "Recovery email cleared.");
                          await loadAll();
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Could not update recovery email");
                        } finally {
                          setSavingRecoveryEmail(false);
                        }
                      }}
                      className="glass-well rounded-xl p-3.5 space-y-3"
                    >
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <label className="block text-xs text-[#A3ACB6]">Recovery email (leave blank to clear)
                          <input type="email" value={recoveryEmailInput} onChange={(e) => setRecoveryEmailInput(e.target.value)} placeholder="backup@example.com" className="ui-input mt-1 w-full px-3 py-2 text-sm" />
                        </label>
                        <label className="block text-xs text-[#A3ACB6]">Current password
                          <input type="password" value={recoveryEmailPass} onChange={(e) => setRecoveryEmailPass(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                        </label>
                      </div>
                      <div className="flex flex-wrap items-end justify-between gap-3 border-t border-[#29313A] pt-3">
                        <label className="block text-xs text-[#A3ACB6]">6-digit authenticator code
                          <input
                            value={recoveryEmailTotp}
                            onChange={(e) => setRecoveryEmailTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                            inputMode="numeric"
                            placeholder="000 000"
                            className="ui-code-input mt-1 block w-40"
                            required
                          />
                        </label>
                        <button type="submit" disabled={savingRecoveryEmail || !recoveryEmailPass || recoveryEmailTotp.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
                          {savingRecoveryEmail ? "Saving…" : "Save recovery email"}
                        </button>
                      </div>
                    </form>
                  )
                )}
                    </SettingRow>
                    <SettingRow title="Recovery codes" value={recoveryRemaining ? `${recoveryRemaining} unused` : <span className="text-[#FFB95F]">None left</span>} about="Each one signs you in once if you do not have your phone." action={<button type="button" aria-expanded={recoveryCodesOpen} onClick={() => toggleSignInForm("codes")} className="ui-btn-secondary px-3 py-2 text-xs">{recoveryCodesOpen ? "Cancel" : "Get new codes"}</button>}>
                      {newRecoveryCodes && (
                        <div role="status" className="space-y-3 rounded-xl border border-[#4BE277]/40 bg-[#0B141C] p-3.5">
                          <div className="flex items-center justify-between gap-3">
                            <p className="text-sm font-semibold text-[#4BE277]">Save these 8 codes now. You will not see them again.</p>
                            <CopyButton text={newRecoveryCodes.join("\n")} sensitive ariaLabel="Copy new recovery codes" className="ui-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-3 py-2 text-xs" />
                          </div>
                          <div className="grid grid-cols-1 gap-1.5 font-mono text-sm text-[#DAE3EE] min-[360px]:grid-cols-2">
                            {newRecoveryCodes.map((code) => <div key={code} className="rounded bg-[#141C24] px-2 py-1">{code}</div>)}
                          </div>
                          <div className="flex justify-end border-t border-[#29313A] pt-3">
                            <button type="button" onClick={() => setNewRecoveryCodes(null)} className="ui-btn-primary px-4 py-2 text-xs">I saved them</button>
                          </div>
                        </div>
                      )}
                      {recoveryCodesOpen && (
                        <form
                          onSubmit={async (e) => {
                            e.preventDefault();
                            if (regenBusy || regenTotp.length !== 6) return;
                    setRegenBusy(true);
                    setErr("");
                    setPrivacyMsg("");
                    try {
                      const res = await api<{ recovery_codes: string[] }>(
                        "/api/account/recovery-codes/regenerate",
                        {
                          method: "POST",
                          body: JSON.stringify({ password: regenPass, totp_code: regenTotp }),
                        },
                      );
                      setNewRecoveryCodes(res.recovery_codes);
                      setRegenPass("");
                      setRegenTotp("");
                      setRecoveryCodesOpen(false);
                      await loadAll();
                    } catch (ex) {
                      setErr(ex instanceof Error ? ex.message : "Failed to regenerate codes");
                    } finally {
                      setRegenBusy(false);
                    }
                          }}
                          autoComplete="off"
                          className="glass-well space-y-3 rounded-xl p-3.5"
                        >
                          <p className="text-xs text-[#FFB95F]">You get 8 new codes. All your old codes stop working.</p>
                          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                            <label className="block text-xs text-[#A3ACB6]">Current password
                              <input type="password" autoComplete="off" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" name="recovery-code-password" value={regenPass} onChange={(e) => setRegenPass(e.target.value)} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
                            </label>
                            <label className="block text-xs text-[#A3ACB6]">6-digit authenticator code
                              <input autoComplete="one-time-code" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" inputMode="numeric" value={regenTotp} onChange={(e) => setRegenTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000 000" className="ui-code-input mt-1 block w-40" required />
                            </label>
                          </div>
                          <div className="flex justify-end border-t border-[#29313A] pt-3">
                            <button type="submit" disabled={regenBusy || !regenPass || regenTotp.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">{regenBusy ? "Working…" : "Replace my codes"}</button>
                          </div>
                        </form>
                      )}
                    </SettingRow>
                    <SettingRow title="Sign out everywhere" about="Lost a laptop? This signs out every browser, including this one. Paired devices keep their access." action={!confirmSignOutAll && <button type="button" onClick={() => setConfirmSignOutAll(true)} className="ui-btn-secondary px-3 py-2 text-xs">Sign out<span className="sr-only"> everywhere</span></button>}>
                      {confirmSignOutAll && (
                        <div className="flex flex-wrap items-center justify-end gap-2" role="group" aria-label="Confirm sign out everywhere">
                          <span className="mr-auto text-xs text-[#FFB4AB]">Sign out of every browser now?</span>
                          <button type="button" onClick={() => setConfirmSignOutAll(false)} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
                          <button
                            type="button"
                      onClick={async () => {
                        try {
                          await api("/api/account/sessions/revoke-all", { method: "POST" });
                          clearVaultSession();
                          try { localStorage.setItem("nooops.session.logout", crypto.randomUUID()); } catch {}
                          window.location.replace("/login");
                        } catch (ex) {
                          setErr(ex instanceof Error ? ex.message : "Could not sign out of all browsers");
                        }
                      }}
                      className="ui-btn-danger px-3 py-2 text-xs"
                          >
                            Sign out everywhere
                          </button>
                        </div>
                      )}
                    </SettingRow>
                  </SettingsCard>
                  <SettingsCard id="code-prompts-title" title="When to ask for a 6-digit code" about="Revealing a key, changing a server and making a backup always need a new code.">
                    <SettingRow
                      title="Moving a key to another folder"
                      about={scopeStepUpGraceSec === -1 ? <span className="text-[#FFB95F]">Keys can be moved without a code. This is not recommended.</span> : "After one code, you can keep dragging keys for this long."}
                      action={
                        <Dropdown
                          label="Ask for a code when moving a key"
                          value={pendingGraceSec ?? scopeStepUpGraceSec}
                          disabled={savingTotpPolicy}
                          options={MOVE_PROMPTS}
                          onChange={changeMovePrompt}
                          className="px-3 py-2 text-sm"
                        />
                      }
                    >
                      {pendingGraceSec !== null && (
                        <CodePrompt label="Asking less often needs a code now." code={graceTotp} busy={savingTotpPolicy} onCode={setGraceTotp} onCancel={() => { setPendingGraceSec(null); setGraceTotp(""); }} onConfirm={() => void saveCodeRules({ scope_step_up_grace_sec: pendingGraceSec, totp_code: graceTotp })} />
                      )}
                    </SettingRow>
                    <SettingRow
                      title="Use each code only once"
                      about="Stricter. Two actions within 30 seconds then need two different codes."
                      action={<Segmented label="Use each code only once" value={totpSingleUse ? "on" : "off"} options={[["on", "On"], ["off", "Off"]]} onChange={(next) => {
                        if ((next === "on") === totpSingleUse) { setConfirmDisableSingleUse(false); return; }
                        if (next === "on") void saveCodeRules({ totp_single_use: true });
                        else { setConfirmDisableSingleUse(true); setDisableSingleUseTotp(""); }
                      }} />}
                    >
                      {confirmDisableSingleUse && totpSingleUse && (
                        <CodePrompt label="Turning this off needs a code." code={disableSingleUseTotp} busy={savingTotpPolicy} onCode={setDisableSingleUseTotp} onCancel={() => { setConfirmDisableSingleUse(false); setDisableSingleUseTotp(""); }} onConfirm={() => void saveCodeRules({ totp_single_use: false, totp_code: disableSingleUseTotp })} />
                      )}
                    </SettingRow>
                  </SettingsCard>
                  <SettingsCard id="account-details-title" title="Details" about="Facts about this account.">
                    {status.account_id && (
                      <SettingRow title="Account ID" value={<span className="font-mono">{status.account_id}</span>} about="Give this to support instead of your email." action={<CopyButton text={status.account_id} ariaLabel="Copy account ID" className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs" />} />
                    )}
                    {accountCreatedAt ? <SettingRow title="Joined" value={formatDateIntl(accountCreatedAt * 1000, unitSystem)} /> : null}
                    {status.site_admin && (
                      <div className="lg:hidden">
                        <SettingRow title="Admin page" about="Accounts and sign-up. Only admins see this." action={<a href="/admin" className="ui-btn-secondary inline-block px-3 py-2 text-xs">Open<span className="sr-only"> the admin page</span></a>} />
                      </div>
                    )}
                  </SettingsCard>
                </>
              )}
              {settingsSection === "preferences" && (
                <>
                  <SettingsCard id="background-settings-title" title="Background">
                    <SettingRow
                      title="Moving background"
                      about="The floating shapes and glow behind the page."
                      action={<Segmented label="Moving background" value={calmBg ? "off" : "on"} options={[["on", "On"], ["off", "Off"]]} onChange={(next) => {
                        const calm = next === "off";
                        setCalmBg(calm);
                        try {
                          if (calm) localStorage.setItem("nooops-calm-bg", "1");
                          else localStorage.removeItem("nooops-calm-bg");
                        } catch {}
                        window.dispatchEvent(new Event("nooops-bg-pref"));
                      }} />}
                    />
                  </SettingsCard>
                  <SettingsCard id="date-settings-title" title="Dates">
                    <SettingRow
                      title="Date format"
                      about={<>Now: <span className="tabular-nums text-[#DAE3EE]">{formatDateTime24(Date.now(), false, unitSystem)}</span></>}
                      action={<Segmented label="Date format" value={unitSystem} options={[["intl", "Day first"], ["us", "Month first"]]} onChange={(next) => {
                        setUnitSystem(next);
                        try { localStorage.setItem("nooops-units", next); } catch {}
                      }} />}
                    />
                  </SettingsCard>
                  <div className="md:hidden">
                    <SettingsCard id="about-title" title="About NoOops">
                      <SettingRow title="Community Edition" about={<a href={LICENSE_URL} target="_blank" rel="noopener noreferrer" className="underline">AGPL-3.0 license</a>} action={<a href={SOURCE_URL} target="_blank" rel="noopener noreferrer" className="ui-btn-secondary inline-block px-3 py-2 text-xs">Source code</a>} />
                    </SettingsCard>
                  </div>
                </>
              )}
              {settingsSection === "accounts" && registration && (
                <RegistrationPanel registration={registration} onChange={setRegistration} formatDate={(ms) => formatDateIntl(ms, unitSystem)} />
              )}
              {settingsSection === "services" && (
                <section className="col-span-full glass-panel rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="custom-services-title">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#29313A] pb-3">
                    <div className="min-w-0">
                      <h2 id="custom-services-title" className="font-headline text-xl text-[#DAE3EE]">Your services</h2>
                      {customServices.length > 0 && <p className="mt-1 text-xs text-[#A3ACB6]">{customServices.length} saved</p>}
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          setErr("");
                          setPrivacyMsg("");
                          setConfirmDeleteServiceId(null);
                          setEditingCustomServiceId(null);
                          setCreatingCustomService((open) => !open);
                        }}
                        className={creatingCustomService ? "ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs" : "ui-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"}
                      >
                        {creatingCustomService ? <><X className="h-3.5 w-3.5" />Cancel</> : <><Plus className="h-3.5 w-3.5" />Add service</>}
                      </button>
                    </div>
                  </div>
                  {creatingCustomService && (
                    <CustomServiceEditor
                      onError={setErr}
                      onCancel={() => setCreatingCustomService(false)}
                      onSave={(created) => {
                        setCatalogue((prev) => [...prev, created]);
                        setCreatingCustomService(false);
                        setPrivacyMsg(`Added custom service "${created.name}".`);
                      }}
                    />
                  )}
                  {customServices.length === 0 ? (
                    !creatingCustomService && (
                      <div className="glass-well rounded-xl p-4 space-y-2">
                        <div className="flex items-center gap-3">
                          <Plug aria-hidden="true" className="h-6 w-6 shrink-0 text-[#4BE277]" />
                          <p className="text-sm font-semibold text-[#DAE3EE]">No custom services yet</p>
                        </div>
                        <p className="text-xs text-[#A3ACB6]">
                          Click <strong className="text-[#DAE3EE]">Add service</strong> above, or choose <strong className="text-[#DAE3EE]">Custom service</strong> when you add a key in Vault.
                        </p>
                      </div>
                    )
                  ) : (
                    <div className="divide-y divide-[#29313A] overflow-visible rounded-lg border border-[#29313A]">
                      {customServices.map((svc, idx) => {
                        const usedCount = secretCountByService.get(svc.id) ?? 0;
                        const confirming = confirmDeleteServiceId === svc.id;
                        const deleting = deletingServiceId === svc.id;
                        const editing = editingCustomServiceId === svc.id;
                        const radiusClass = idx === 0
                          ? (customServices.length === 1 ? "rounded-lg" : "rounded-t-lg")
                          : (idx === customServices.length - 1 ? "rounded-b-lg" : "");
                        return (
                          <div key={svc.id} className={`bg-[#0A141C]/55 px-3.5 py-3 space-y-3 ${radiusClass}`}>
                            <div className="flex flex-wrap items-center justify-between gap-3">
                              <div className="flex items-center gap-3 min-w-0 flex-1">
                                <ServiceBrandIcon
                                  serviceId={svc.id}
                                  brandId={svc.brand_id}
                                  customIcon={svc.icon_data_url}
                                  brandName={svc.name}
                                  className="h-9 w-9 shrink-0"
                                />
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="text-sm font-medium text-[#DAE3EE] truncate">{svc.name}</span>
                                    <span className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${usedCount > 0 ? "bg-[#FFB95F]/15 text-[#FFB95F]" : "bg-[#222B33] text-[#A3ACB6]"}`}>
                                      {usedCount === 0 ? "Unused" : `${usedCount} ${usedCount === 1 ? "key" : "keys"}`}
                                    </span>
                                  </div>
                                  <div className="mt-0.5 truncate font-mono text-xs text-[#A3ACB6]">
                                    {svc.base_url} · {svc.auth_header ?? "Authorization"}{svc.auth_prefix ? ` (${svc.auth_prefix.trim()})` : ""}
                                  </div>
                                </div>
                              </div>
                              <div className="flex flex-wrap items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  aria-expanded={editing}
                                  onClick={() => {
                                    setErr("");
                                    setPrivacyMsg("");
                                    setConfirmDeleteServiceId(null);
                                    setCreatingCustomService(false);
                                    setEditingCustomServiceId((cur) => (cur === svc.id ? null : svc.id));
                                  }}
                                  className="ui-btn-secondary inline-flex min-h-9 items-center gap-1.5 px-3 text-xs"
                                >
                                  <Pencil className="h-3.5 w-3.5" />{editing ? "Close" : "Edit"}
                                </button>
                                {usedCount > 0 ? (
                                  <div className="flex items-center gap-2">
                                    <span id={`svc-in-use-${svc.id}`} className="text-[11px] text-[#A3ACB6]">In use in Vault</span>
                                    <button
                                      type="button"
                                      disabled
                                      aria-describedby={`svc-in-use-${svc.id}`}
                                      title="Edit or delete keys using this service in Vault first before deleting"
                                      className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[#29313A] px-3 text-xs text-[#A3ACB6] opacity-45 cursor-not-allowed"
                                    >
                                      <Trash2 className="h-3.5 w-3.5" />Delete
                                    </button>
                                  </div>
                                ) : confirming ? (
                                  <div className="inline-flex items-center gap-2" role="group" aria-label={`Confirm deleting ${svc.name}`}>
                                    <span className="text-xs text-[#FFB4AB]">Delete?</span>
                                    <button
                                      type="button"
                                      disabled={deleting}
                                      onClick={() => void handleDeleteCustomService(svc)}
                                      className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50"
                                    >
                                      {deleting ? "Deleting…" : "Yes"}
                                    </button>
                                    <button
                                      type="button"
                                      disabled={deleting}
                                      onClick={() => setConfirmDeleteServiceId(null)}
                                      className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50"
                                    >
                                      Cancel
                                    </button>
                                  </div>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setErr("");
                                      setPrivacyMsg("");
                                      setEditingCustomServiceId(null);
                                      setConfirmDeleteServiceId(svc.id);
                                    }}
                                    aria-label={`Delete custom service ${svc.name}`}
                                    className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[#29313A] px-3 text-xs text-[#FFB4AB] hover:bg-[#93000A]/20"
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />Delete
                                  </button>
                                )}
                              </div>
                            </div>
                            {editing && (
                              <CustomServiceEditor
                                initial={svc}
                                inUseCount={usedCount}
                                onError={setErr}
                                onCancel={() => setEditingCustomServiceId(null)}
                                onSave={(updated) => {
                                  setCatalogue((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
                                  setEditingCustomServiceId(null);
                                  setPrivacyMsg(`Updated custom service "${updated.name}".`);
                                }}
                              />
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              )}
              {settingsSection === "github" && (
                <>
<section className="glass-panel flex min-w-0 flex-col rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="github-settings-title">
              <div className="flex items-start justify-between gap-3 border-b border-[#29313A] pb-3">
                <div className="min-w-0"><h2 id="github-settings-title" className="font-headline text-xl text-[#DAE3EE]">Connected accounts</h2><p className="mt-1 text-xs text-[#A3ACB6]">Connect each GitHub account whose repositories you want to see here.</p></div>
                <span className="shrink-0 text-xs text-[#A3ACB6] pt-1">{ghStatus.connections.filter(c => !c.legacy).length} connected</span>
              </div>
              {ghStatus.connections.length > 0 && <p className="text-xs leading-relaxed text-[#A3ACB6]">Disconnecting an account removes its access. Folders you imported and keys you saved stay.</p>}
              {ghStatus.connections.length > 0 && <div className="divide-y divide-[#29313A] overflow-hidden rounded-lg border border-[#29313A]">
                {ghStatus.connections.map((connection) => {
                  const confirmingDisconnect = confirmDisconnectGhId === connection.id;
                  return (
                    <div key={connection.id} className="bg-[#0A141C]/55 px-3 py-3 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-2 text-sm text-[#DAE3EE]"><span className="h-2 w-2 rounded-full bg-[#4BE277]" /><span className="font-mono">@{sanitizeSingleLineText(connection.github_login)}</span>{connection.legacy && <span>Legacy OAuth · Reconnect and revoke the old grant on GitHub</span>}</div>
                        <div className="flex gap-2">
                          <button type="button" onClick={() => void handleSyncGitHub(undefined, connection.id)} disabled={ghSyncing || connection.legacy} className="inline-flex min-h-9 items-center gap-2 rounded-lg border border-[#29313A] px-3 text-xs text-[#DAE3EE] hover:bg-[#222B33] disabled:opacity-50 whitespace-nowrap shrink-0"><RefreshCw className={`h-3.5 w-3.5 ${ghSyncing ? "animate-spin" : ""}`} />Sync</button>
                          <button
                            type="button"
                            onClick={() => {
                              setErr("");
                              setConfirmDisconnectGhId(confirmingDisconnect ? null : connection.id);
                              setGhDisconnectTotp("");
                            }}
                            className="inline-flex min-h-9 items-center gap-2 rounded-lg border border-[#29313A] px-3 text-xs text-[#FFB4AB] hover:bg-[#93000A]/20 whitespace-nowrap shrink-0"
                          >
                            <LogOut className="h-3.5 w-3.5" />{confirmingDisconnect ? "Cancel" : "Disconnect"}
                          </button>
                        </div>
                      </div>
                      {confirmingDisconnect && (
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleDisconnectGitHub(connection.id, ghDisconnectTotp);
                          }}
                          className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-2.5"
                        >
                          <span className="w-full sm:w-auto sm:mr-auto text-xs text-[#FFB95F]">
                            Enter your 6-digit authenticator code to disconnect @{sanitizeSingleLineText(connection.github_login)}.
                          </span>
                          <input
                            aria-label={`6-digit authenticator code to disconnect ${sanitizeSingleLineText(connection.github_login)}`}
                            autoComplete="one-time-code"
                            inputMode="numeric"
                            value={ghDisconnectTotp}
                            onChange={(e) => setGhDisconnectTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                            placeholder="000 000"
                            className="ui-code-input w-32 py-1.5 text-xs focus:border-[#FFB95F]"
                            required
                          />
                          <button
                            type="button"
                            disabled={ghDisconnecting}
                            onClick={() => {
                              setConfirmDisconnectGhId(null);
                              setGhDisconnectTotp("");
                            }}
                            className="ui-btn-secondary px-3 py-1.5 text-xs"
                          >
                            Cancel
                          </button>
                          <button
                            type="submit"
                            disabled={ghDisconnecting || ghDisconnectTotp.length !== 6}
                            className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50"
                          >
                            {ghDisconnecting ? "Disconnecting…" : "Confirm disconnect"}
                          </button>
                        </form>
                      )}
                    </div>
                  );
                })}
              </div>}
              {!ghStatus.oauth_configured && <p className="text-xs text-[#A3ACB6]">Signing in with GitHub is not set up on this server. You can still sync once with a personal access token.</p>}
              <div className={`mt-auto flex flex-wrap justify-end gap-2 ${ghStatus.connections.length > 0 || !ghStatus.oauth_configured ? "border-t border-[#29313A] pt-3" : ""}`}>
                {ghStatus.oauth_configured && (
                  <button
                    type="button"
                    onClick={() => void handleStartGitHubOAuth()}
                    className="inline-flex min-h-10 items-center rounded-lg bg-[#22C55E] px-4 text-xs font-semibold text-[#002B10] hover:bg-[#4BE277]"
                  >
                    {ghStatus.connected ? "Add GitHub account" : "Connect GitHub"}
                  </button>
                )}
                {ghStatus.connections.length > 1 && <button type="button" onClick={() => void handleSyncGitHub()} disabled={ghSyncing} className="ui-btn-secondary inline-flex min-h-10 items-center gap-2 px-4 text-xs disabled:opacity-50"><RefreshCw className={`h-4 w-4 ${ghSyncing ? "animate-spin" : ""}`} />Sync all accounts</button>}
                <button type="button" onClick={() => setGhSyncOpen(true)} className="ui-btn-secondary inline-flex min-h-10 items-center px-4 text-xs">Use a token instead</button>
              </div>
            </section>
<section className="glass-panel flex min-w-0 flex-col rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="github-scopes-title">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#29313A] pb-3">
                <div>
                  <h2 id="github-scopes-title" className="font-headline text-xl text-[#DAE3EE]">What to import</h2>
                  <p className="mt-1 text-xs text-[#A3ACB6]">Choose which organizations and repositories the next syncs may bring in.</p>
                </div>
                {githubScopesDirty && (
                  <span className="rounded-md bg-[#222B33] border border-[#FFB95F]/40 px-2 py-0.5 text-xs text-[#FFB95F]">
                    Unsaved changes
                  </span>
                )}
              </div>
              <GitHubScopePicker accounts={orgs.filter((o) => !o.is_folders)} repositories={repos.filter((r) => !r.is_manual)} scopes={githubScopes} includeAll={githubIncludeAll} onIncludeAllChange={setGitHubIncludeAllScopes} onChange={setGitHubScopeIncluded} />
              <div className="mt-auto flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3">
                {githubScopesDirty && (
                  <button
                    type="button"
                    disabled={savingGitHubScopes}
                    onClick={() => { setGitHubScopes(savedGitHubScopes); setGitHubIncludeAll(savedGitHubIncludeAll); }}
                    className="ui-btn-secondary min-h-10 px-4 text-xs disabled:opacity-50"
                  >
                    Discard
                  </button>
                )}
                <button type="button" onClick={() => void handleSaveGitHubScopes()} disabled={savingGitHubScopes || !githubScopesDirty} className="ui-btn-primary min-h-10 px-4 text-xs disabled:opacity-50">
                  {savingGitHubScopes ? "Saving…" : "Save"}
                </button>
              </div>
            </section>
                </>
              )}
              {settingsSection === "backups" && (
                <>
<section className="glass-panel flex min-w-0 flex-col rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="backup-settings-title">
              <div className="border-b border-[#29313A] pb-3"><h2 id="backup-settings-title" className="font-headline text-xl text-[#DAE3EE]">Download a backup</h2><p className="mt-1 text-xs text-[#A3ACB6]">Export an encrypted copy of your vault protected by a passphrase.</p></div>
              <form
              onSubmit={handleExportBackup}
              autoComplete="off"
              className="flex flex-1 flex-col space-y-4"
            >
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <label htmlFor="backupPass" className="block text-xs text-[#A3ACB6]">Passphrase for this backup (at least 12 characters)</label>
                    <p className="mt-0.5 text-[11px] text-[#A3ACB6]">
                      {backupPassMode === "words"
                        ? "12 random words generated in your browser. Keep it separate to open the backup."
                        : "64 random characters generated in your browser. Best for a password manager."}
                    </p>
                  </div>
                  <div className="inline-flex items-center gap-1 rounded-lg glass-well p-1 text-xs" role="group" aria-label="Passphrase format">
                    <button
                      type="button"
                      aria-pressed={backupPassMode === "words"}
                      onClick={() => {
                        const gen = generateBackupPassphrase("words");
                        setBackupPassMode("words");
                        setBackupPass(gen);
                        setGeneratedBackupPass(gen);
                      }}
                      className={`rounded-md px-2.5 py-1 font-medium transition ${
                        backupPassMode === "words"
                          ? "bg-[#182028] text-[#DAE3EE]"
                          : "text-[#A3ACB6] hover:text-[#DAE3EE]"
                      }`}
                    >
                      Words
                    </button>
                    <button
                      type="button"
                      aria-pressed={backupPassMode === "chars"}
                      onClick={() => {
                        const gen = generateBackupPassphrase("chars");
                        setBackupPassMode("chars");
                        setBackupPass(gen);
                        setGeneratedBackupPass(gen);
                      }}
                      className={`rounded-md px-2.5 py-1 font-medium transition ${
                        backupPassMode === "chars"
                          ? "bg-[#182028] text-[#DAE3EE]"
                          : "text-[#A3ACB6] hover:text-[#DAE3EE]"
                      }`}
                    >
                      Characters
                    </button>
                  </div>
                </div>
                <div className="flex flex-col gap-2">
                  <input
                    id="backupPass"
                    type="text"
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    data-bwignore="true"
                    value={backupPass}
                    onChange={(e) => setBackupPass(e.target.value)}
                    className="ui-input w-full min-w-0 px-3 py-2 font-mono text-xs"
                    required
                  />
                  <div className="flex justify-end gap-2">
                    <CopyButton
                      text={backupPass}
                      sensitive
                      ariaLabel="Copy backup passphrase"
                      className="ui-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-3 py-2 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const gen = generateBackupPassphrase(backupPassMode);
                        setBackupPass(gen);
                        setGeneratedBackupPass(gen);
                      }}
                      className="ui-btn-secondary inline-flex shrink-0 items-center gap-1.5 px-3 py-2 text-xs"
                    >
                      <RefreshCw className="h-3.5 w-3.5" /> Generate new
                    </button>
                  </div>
                </div>
                {backupPass.length > 0 && !backupPassEval.valid && (
                  <p role="alert" className="text-xs text-[#FFB4AB]">
                    {backupPassEval.reason}
                  </p>
                )}
                {backupPassManuallyEdited && (
                  <p role="note" className="rounded-lg border border-[#FFB95F]/40 bg-[#222B33] px-3 py-2 text-xs text-[#FFB95F]">
                    You edited the generated passphrase. Custom passphrases often have lower entropy than a random 12-word EFF passphrase. Click Generate new unless you need a custom phrase.
                  </p>
                )}
              </div>
              <div className="mt-auto flex flex-wrap items-end justify-between gap-3 border-t border-[#29313A] pt-3">
                <div className="space-y-1">
                  <label htmlFor="backupTotp" className="block text-xs text-[#A3ACB6]">Authenticator code</label>
                  <input
                    id="backupTotp"
                    autoComplete="one-time-code"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    data-bwignore="true"
                    value={backupTotp}
                    onChange={(e) => setBackupTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    inputMode="numeric"
                    placeholder="000 000"
                    className="ui-code-input w-40"
                    required
                  />
                </div>
                <button disabled={exportingBackup || backupTotp.length !== 6 || !backupPassEval.valid} title="Create and download an encrypted copy of your vault" className="ui-btn-primary inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs shrink-0 disabled:opacity-50">
                  <Download className="w-4 h-4" /> {exportingBackup ? "Exporting..." : "Download backup"}
                </button>
              </div>
              </form>
            </section>
            <section className="glass-panel flex min-w-0 flex-col rounded-xl p-4 sm:p-5 space-y-4" aria-labelledby="restore-settings-title">
              <div className="border-b border-[#29313A] pb-3">
                <h2 id="restore-settings-title" className="font-headline text-xl text-[#DAE3EE]">Restore a backup</h2>
                <p className="mt-1 text-xs text-[#A3ACB6]">Adds missing folders, services and keys. Matching keys may be overwritten.</p>
              </div>
              <form
                onSubmit={handleRestoreBackup}
                autoComplete="off"
                className="flex flex-1 flex-col space-y-4"
              >
                <div className="space-y-1.5">
                  <label htmlFor="restoreFile" className="block text-xs text-[#A3ACB6]">Backup file (<code className="font-mono">.nps</code>, or an older <code className="font-mono">.nooops-backup</code>)</label>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <label
                      htmlFor="restoreFile"
                      className="ui-btn-secondary inline-flex cursor-pointer items-center gap-1.5 px-3 py-2 text-xs"
                    >
                      <Upload className="h-3.5 w-3.5" /> {restoreBundle ? "Change file" : "Choose .nps file"}
                    </label>
                    <input
                      ref={restoreInputRef}
                      id="restoreFile"
                      type="file"
                      accept=".nps,.nooops-backup,.json"
                      onChange={(e) => {
                        const picked = e.target.files?.[0] ?? null;
                        e.currentTarget.value = "";
                        void handleSelectRestoreFile(picked);
                      }}
                      className="sr-only"
                    />
                    {restoreBundle ? (
                      <span className="inline-flex items-center gap-2 rounded-lg glass-well px-2.5 py-1.5 text-xs text-[#DAE3EE]">
                        <Check className="h-3.5 w-3.5 text-[#4BE277] shrink-0" />
                        <span className="font-mono">{restoreFileName}</span>
                        <span className="text-[11px] text-[#A3ACB6]">
                          ({restoreFileSize >= 1024 ? `${(restoreFileSize / 1024).toFixed(1)} KB` : `${restoreFileSize} B`})
                        </span>
                        <button
                          type="button"
                          onClick={clearRestoreFile}
                          aria-label="Clear selected backup file"
                          className="ml-0.5 rounded p-0.5 text-[#A3ACB6] hover:text-[#DAE3EE]"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </span>
                    ) : (
                      <span className="text-xs text-[#A3ACB6]">No file selected</span>
                    )}
                  </div>
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="restorePass" className="block text-xs text-[#A3ACB6]">Backup passphrase</label>
                  <div className="flex gap-2">
                    <input
                      id="restorePass"
                      type={restorePassVisible ? "text" : "password"}
                      autoComplete="off"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      value={restorePass}
                      onChange={(e) => setRestorePass(e.target.value)}
                      placeholder="Passphrase of this backup"
                      className="ui-input min-w-0 flex-1 px-3 py-2 font-mono text-xs sm:text-sm"
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setRestorePassVisible((v) => !v)}
                      aria-label={restorePassVisible ? "Hide backup passphrase" : "Show backup passphrase"}
                      className="ui-btn-secondary inline-flex shrink-0 items-center justify-center px-3 py-2 text-xs"
                    >
                      {restorePassVisible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                {restoreUrls.length > 0 && (
                  <fieldset className="glass-well rounded-lg p-3 space-y-2 text-xs text-warn" key={JSON.stringify(restoreUrls)}>
                    <legend>New service destinations</legend>
                    <p>Each service will receive real credentials. Verify every URL and enter a fresh authenticator code.</p>
                    {restoreUrls.map(url => (
                      <label key={url} className="flex items-start gap-2">
                        <input type="checkbox" name="confirmedServiceUrl" value={url} required />
                        <span className="break-all">I trust <code>{url}</code></span>
                      </label>
                    ))}
                  </fieldset>
                )}
                <label className="flex items-start gap-2 text-xs text-ink-secondary">
                  <input type="checkbox" checked={restoreLegacy} onChange={e => setRestoreLegacy(e.target.checked)} />
                  Confirm OpenFace compatibility for older witness keys. This restores their original v1 and v2 signatures.
                  Only enable this for dedicated witness keys. Newer keys retain their saved settings.
                </label>
                <div className="mt-auto flex flex-wrap items-end justify-between gap-3 border-t border-[#29313A] pt-3">
                  <div className="space-y-1">
                    <label htmlFor="restoreTotp" className="block text-xs text-[#A3ACB6]">Authenticator code</label>
                    <input
                      id="restoreTotp"
                      autoComplete="one-time-code"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      value={restoreTotp}
                      onChange={(e) => setRestoreTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                      inputMode="numeric"
                      placeholder="000 000"
                      className="ui-code-input w-40"
                      required
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={restoreBusy || !restoreBundle}
                    className="ui-btn-primary inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs shrink-0 disabled:opacity-50"
                  >
                    <Upload className="w-4 h-4" /> {restoreBusy ? "Restoring..." : "Restore backup"}
                  </button>
                </div>
              </form>
            </section>
                </>
              )}
              {settingsSection === "danger" && (
                <>
{/* Privacy & Permanent Erasure */}
            <section aria-labelledby="danger-zone-title" className="col-span-full glass-panel glass-panel-danger rounded-xl p-4 sm:p-5 space-y-5">
              <div className="border-b border-[#FFB4AB]/20 pb-3">
                <h2 id="danger-zone-title" className="font-headline text-xl text-[#DAE3EE]">This cannot be undone</h2>
                <p className="mt-1 text-xs text-[#A3ACB6]">Backups you downloaded stay with you. The <a href="https://nooops.dev/privacy" target="_blank" rel="noopener noreferrer" className="underline">Privacy Policy</a> explains what we keep and for how long.</p>
              </div>
              <div className="grid grid-cols-1 gap-4 @4xl:grid-cols-2">
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (purgeBusy || purgeTotp.length !== 6) return;
                    if (!confirmPurgeAll) {
                      setConfirmPurgeAll(true);
                      return;
                    }
                    setPurgeBusy(true);
                    setErr("");
                    setPrivacyMsg("");
                    try {
                      const res = await api<{ deleted: number; deleted_items: number; deleted_signing_keys?: number }>("/api/secrets", {
                        method: "DELETE",
                        headers: { "X-TOTP-Code": purgeTotp },
                      });
                      setPurgeTotp("");
                      setConfirmPurgeAll(false);
                      setPrivacyMsg(`Permanently deleted ${countLabel(res.deleted, res.deleted_items, res.deleted_signing_keys ?? 0)}.`);
                      await loadAll();
                    } catch (ex) {
                      setErr(ex instanceof Error ? ex.message : "Could not empty the vault");
                    } finally {
                      setPurgeBusy(false);
                    }
                  }}
                  autoComplete="off"
                  data-form-type="other"
                  data-lpignore="true"
                  data-1p-ignore="true"
                  className="group rounded-lg bg-[#060F16]/80 border border-[#FFB4AB]/30 p-4 space-y-3"
                >
                  <details className="group">
                  <summary className="flex cursor-pointer list-none select-none items-center justify-between gap-4"><span className="min-w-0"><span className="block text-sm font-semibold text-[#FFB4AB]">Empty the vault</span><span className="mt-0.5 block text-xs font-normal leading-relaxed text-[#A3ACB6]">Deletes every key, note and file. Your account, folders and paired devices stay.</span></span><ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#FFB4AB] transition-transform group-open:rotate-180" /></summary>
                  <div className="mt-3 space-y-3">
                  <p className="text-xs text-[#A3ACB6]">
                    Keys keep working at the provider until you revoke them there. Enter your authenticator code to continue.
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <input
                      aria-label="6-digit authenticator code to empty the vault"
                      autoComplete="one-time-code"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      value={purgeTotp}
                      onChange={(e) => { setPurgeTotp(e.target.value.replace(/\D/g, "").slice(0, 6)); setConfirmPurgeAll(false); }}
                      inputMode="numeric"
                      placeholder="000 000"
                      className="ui-code-input w-40 focus:border-[#FFB4AB]"
                      required
                    />
                    {confirmPurgeAll ? (
                      <div className="inline-flex items-center gap-2 shrink-0" role="group" aria-label="Confirm emptying the vault">
                        <span className="text-xs text-[#FFB4AB]">Are you sure?</span>
                        <button type="submit" disabled={purgeBusy || purgeTotp.length !== 6} className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50">{purgeBusy ? "Deleting..." : "Yes"}</button>
                        <button type="button" disabled={purgeBusy} onClick={() => setConfirmPurgeAll(false)} className="ui-btn-secondary px-3 py-1.5 text-xs">No</button>
                      </div>
                    ) : (
                      <button type="submit" disabled={purgeBusy || purgeTotp.length !== 6} title="Permanently delete every key, note and file after confirmation" className="ui-btn-danger px-3 py-1.5 text-xs shrink-0 disabled:opacity-50">
                        Empty the vault
                      </button>
                    )}
                  </div>
                  </div>
                  </details>
                </form>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (deleteAccBusy || deleteAccConfirm !== "DELETE") return;
                    setDeleteAccBusy(true);
                    setErr("");
                    try {
                      await api("/api/account", {
                        method: "DELETE",
                        body: JSON.stringify({
                          password: deleteAccPass,
                          code: deleteAccCode,
                          use_recovery: deleteAccUseRecovery,
                          confirm: deleteAccConfirm,
                        }),
                      });
                      clearVaultSession();
                      window.location.replace("/");
                    } catch (ex) {
                      setErr(ex instanceof Error ? ex.message : "Failed to delete account");
                    } finally {
                      setDeleteAccBusy(false);
                    }
                  }}
                  autoComplete="off"
                  data-form-type="other"
                  data-lpignore="true"
                  data-1p-ignore="true"
                  className="group rounded-lg bg-[#060F16]/80 border border-[#FFB4AB]/30 p-4 space-y-2.5"
                >
                  <details className="group">
                  <summary className="flex cursor-pointer list-none select-none items-center justify-between gap-4"><span className="min-w-0"><span className="block text-sm font-semibold text-[#FFB4AB]">Delete account</span><span className="mt-0.5 block text-xs font-normal leading-relaxed text-[#A3ACB6]">Removes your account, vault, paired devices and sign-ins.</span></span><ChevronDown aria-hidden="true" className="h-4 w-4 shrink-0 text-[#FFB4AB] transition-transform group-open:rotate-180" /></summary>
                  <div className="mt-3 space-y-4">
                  <p className="text-xs text-[#A3ACB6]">
                    Keys keep working at the provider until you revoke them there.
                  </p>
                  <label className="block text-xs text-[#A3ACB6]">Your password
                    <input
                      type="password"
                      autoComplete="off"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      name="account-deletion-password"
                      value={deleteAccPass}
                      onChange={(e) => setDeleteAccPass(e.target.value)}
                      className="ui-input mt-1 w-full px-3 py-2 text-sm focus:border-[#FFB4AB]"
                      required
                    />
                  </label>
                  <div className="space-y-1.5">
                    <label className="block text-xs text-[#A3ACB6]">{deleteAccUseRecovery ? "Recovery code" : "Authenticator code"}
                      <input
                        autoComplete={deleteAccUseRecovery ? "off" : "one-time-code"}
                        data-1p-ignore="true"
                        data-lpignore="true"
                        data-bwignore="true"
                        value={deleteAccCode}
                        onChange={(e) => setDeleteAccCode(e.target.value)}
                        inputMode={deleteAccUseRecovery ? "text" : "numeric"}
                        placeholder={deleteAccUseRecovery ? undefined : "000 000"}
                        className={deleteAccUseRecovery ? "ui-input mt-1 w-full px-3 py-2 font-mono text-sm focus:border-[#FFB4AB]" : "ui-code-input mt-1 block w-40 focus:border-[#FFB4AB]"}
                        required
                      />
                    </label>
                    <button type="button" onClick={() => { setDeleteAccUseRecovery(!deleteAccUseRecovery); setDeleteAccCode(""); }} className="min-h-6 text-xs text-[#DAE3EE] underline">
                      {deleteAccUseRecovery ? "Use an authenticator code" : "No phone? Use a recovery code"}
                    </button>
                  </div>
                  <label className="block text-xs text-[#A3ACB6]">Type DELETE to confirm
                    <input
                      autoComplete="off"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      data-bwignore="true"
                      value={deleteAccConfirm}
                      onChange={(e) => setDeleteAccConfirm(e.target.value)}
                      className="ui-input mt-1 w-full px-3 py-2 font-mono text-sm focus:border-[#FFB4AB]"
                      required
                    />
                  </label>
                  <div className="flex justify-end border-t border-[#FFB4AB]/20 pt-3">
                    <button disabled={deleteAccBusy || !deleteAccPass || !deleteAccCode.trim() || deleteAccConfirm !== "DELETE"} title="Permanently erase this account after all checks pass" className="ui-btn-danger px-3.5 py-1.5 text-xs disabled:opacity-50">
                      {deleteAccBusy ? "Deleting..." : "Delete account"}
                    </button>
                  </div>
                  </div>
                  </details>
                </form>
              </div>
            </section>
                </>
              )}
            </SettingsColumns>
            </div>
            </section>
          </div>
        )}

        {tab === "security" && (
          <div key="security" className="animate-view flex-1 min-h-0 md:overflow-y-auto tall:overflow-hidden flex flex-col lg:grid" style={{ gridTemplateColumns: `${sidebarWidth}px minmax(0, 1fr)` }}>
            <ScopePanel open={false} close={() => {}} width={sidebarWidth} setWidth={setSidebarWidth} footer={
              <div className="rounded-lg border border-[#29313A] bg-[#141C24]/80 px-3 py-2 flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="w-2 h-2 rounded-full bg-[#4BE277] shrink-0" />
                  <span className="font-mono text-[#DAE3EE] truncate">{status.username}</span>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  aria-label="Sign out"
                  className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#FFB4AB]"
                >
                  <LogOut className="w-4 h-4" />
                </button>
              </div>
            }>
              <div className="space-y-3">
                  <PageMenu name="Access" groups={accessPages} current={securitySection} onSelect={openAccess} />
                </div>
            </ScopePanel>
            <section className="min-w-0 p-3.5 sm:p-4 pt-[4.5rem] pb-24 md:pt-4 md:pb-0 lg:p-8 lg:pb-0 w-full tall:flex-1 tall:min-h-0 flex flex-col">
              <div className="shrink-0">
                <PageTitle groups={accessPages} current={securitySection} />
                <PagePicker name="Access" groups={accessPages} current={securitySection} onSelect={openAccess} />
              </div>
              <div key={securitySection} className={securitySection === "audit" ? "animate-view tall:flex-1 tall:min-h-0 md:flex md:flex-col mt-4 md:pb-4" : "animate-view page-scroll mt-4 pb-6"}>
            {securitySection === "devices" && (
          <div className="space-y-6">
          <div className="glass-panel rounded-xl p-4 sm:p-5 lg:p-6 flex flex-col gap-4">
            <div className="flex items-center justify-between gap-3 border-b border-[#29313A] pb-2">
              <div className="min-w-0">
                <h2 className="font-headline text-xl text-[#DAE3EE]">Connect a device or server</h2>
                <p className="mt-1 text-xs text-[#A3ACB6]">Run the command on it, then type the code it shows you here.</p>
              </div>
            </div>

            {approveMsg && (
              <div role="status" className="rounded-lg bg-[#4BE277]/15 border border-[#4BE277]/30 p-3 text-sm text-[#4BE277]">
                {approveMsg}
              </div>
            )}
            {denyMsg && (
              <div role="status" className="rounded-lg bg-[#222B33] border border-[#5A626C] p-3 text-sm text-[#DAE3EE]">
                {denyMsg}
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
              <div className="lg:col-span-5">
            <form onSubmit={handleLookupCode} className="h-full">
              {(() => {
                const rawCode = pairCode.replace(/[^0-9A-Za-z]/g, "").toUpperCase().slice(0, 8);
                const leftCode = rawCode.slice(0, 4);
                const rightCode = rawCode.slice(4, 8);
                const updateParts = (nextLeft: string, nextRight: string) => {
                  const combined = `${nextLeft}${nextRight}`.slice(0, 8);
                  setPairCode(formatPairingCode(combined));
                };
                return (
                  <div className="glass-well rounded-xl p-4 sm:p-5 h-full flex flex-col justify-between gap-4">
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-[#DAE3EE]">Enter pairing code</div>
                        <div className="text-xs text-[#A3ACB6]">8-character code shown in your terminal</div>
                      </div>
                      <span className={`shrink-0 whitespace-nowrap font-mono text-xs px-2 py-0.5 rounded-full border tabular-nums ${rawCode.length === 8 ? "bg-[#4BE277]/15 border-[#4BE277]/50 text-[#4BE277]" : "bg-[#222B33] border-[#29313A] text-[#A3ACB6]"}`}>
                        {rawCode.length} / 8
                      </span>
                    </div>
                    <div className="my-auto flex items-center justify-center gap-2 min-w-0">
                        <input
                          ref={pairLeftRef}
                          aria-label="Pairing code first 4 characters"
                          value={leftCode}
                          onChange={(e) => {
                            const clean = e.target.value.toUpperCase().replace(/[^0-9A-Z]/g, "");
                            if (clean.length > 4) {
                              updateParts(clean.slice(0, 4), clean.slice(4, 8));
                              pairRightRef.current?.focus();
                            } else {
                              updateParts(clean, rightCode);
                              if (clean.length === 4) pairRightRef.current?.focus();
                            }
                          }}
                          onPaste={(e) => {
                            const pasted = e.clipboardData.getData("text").toUpperCase().replace(/[^0-9A-Z]/g, "");
                            if (pasted.length > 4) {
                              e.preventDefault();
                              updateParts(pasted.slice(0, 4), pasted.slice(4, 8));
                              pairRightRef.current?.focus();
                            }
                          }}
                          autoCapitalize="characters"
                          autoCorrect="off"
                          spellCheck={false}
                          maxLength={4}
                          placeholder="XXXX"
                          className="ui-input ui-pair-input flex-1 max-w-32 px-2 py-2.5 text-center font-mono text-lg tracking-[0.22em] uppercase tabular-nums"
                          required
                        />
                        <span className="font-mono text-lg text-[#A3ACB6] select-none" aria-hidden="true">-</span>
                        <input
                          ref={pairRightRef}
                          aria-label="Pairing code last 4 characters"
                          value={rightCode}
                          onChange={(e) => {
                            const clean = e.target.value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 4);
                            updateParts(leftCode, clean);
                          }}
                          onPaste={(e) => {
                            const pasted = e.clipboardData.getData("text").toUpperCase().replace(/[^0-9A-Z]/g, "");
                            if (pasted.length > 4) {
                              e.preventDefault();
                              updateParts(pasted.slice(0, 4), pasted.slice(4, 8));
                            }
                          }}
                          onKeyDown={(e) => {
                            if (e.key === "Backspace" && rightCode.length === 0) {
                              e.preventDefault();
                              pairLeftRef.current?.focus();
                            }
                          }}
                          autoCapitalize="characters"
                          autoCorrect="off"
                          spellCheck={false}
                          maxLength={4}
                          placeholder="XXXX"
                          className="ui-input ui-pair-input flex-1 max-w-32 px-2 py-2.5 text-center font-mono text-lg tracking-[0.22em] uppercase tabular-nums"
                          required
                        />
                      </div>
                      <button
                        type="submit"
                        disabled={lookingUpCode || rawCode.length < 8}
                        className="ui-btn-primary w-full px-5 py-2.5 text-xs sm:text-sm disabled:opacity-45"
                      >
                        {lookingUpCode ? "Looking up..." : "Find request"}
                      </button>
                  </div>
                );
              })()}
            </form>
              </div>
              <div className="lg:col-span-7">


            {!pendingReq ? (() => {
              const urlArg = typeof window !== "undefined" && window.location.origin !== "https://app.nooops.dev"
                ? ` --url ${window.location.origin}`
                : "";
              const unixCmd = `curl -fsSL https://nooops.dev/i | sh && nooops connect${urlArg}`;
              const winCmd = `iex (irm https://nooops.dev/i.ps1); nooops connect${urlArg}`;
              return (
              <div className="glass-well rounded-xl p-4 sm:p-5 h-full flex flex-col justify-between gap-3 text-xs">
                <div className="font-medium text-[#DAE3EE]">Install &amp; pair on any device</div>
                <div className="space-y-2">
                  <div className="rounded-lg border border-[#29313A] bg-[#060F16] p-3 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-[#A3ACB6]">
                      <span>macOS / Linux</span>
                      <CopyButton
                        text={unixCmd}
                        className="inline-flex items-center gap-1 text-[#4BE277] hover:underline"
                      />
                    </div>
                    <code className="block font-mono text-[11px] text-[#DAE3EE] whitespace-pre-wrap break-normal">
                      {unixCmd}
                    </code>
                  </div>
                  <div className="rounded-lg border border-[#29313A] bg-[#060F16] p-3 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-[#A3ACB6]">
                      <span>Windows (PowerShell)</span>
                      <CopyButton
                        text={winCmd}
                        className="inline-flex items-center gap-1 text-[#4BE277] hover:underline"
                      />
                    </div>
                    <code className="block font-mono text-[11px] text-[#DAE3EE] whitespace-pre-wrap break-normal">
                      {winCmd}
                    </code>
                  </div>
                </div>
              </div>
              );
            })() : (
                <Notice tone="ok" className="h-full justify-center lg:items-center">Request found. Review and approve it below.</Notice>
              )}


              </div>
            </div>

            {pendingReq && (
              <form onSubmit={handleApproveDevice} className="space-y-4">
                <section className="glass-well rounded-xl p-3 space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <div className="w-7 h-7 rounded bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 overflow-hidden text-[#4BE277]">
                      <DeviceOsIcon os={pendingReq.os || pendingReq.user_agent} className="w-4 h-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold">
                        {pendingReq.kind === "ssh_host"
                          ? `New SSH Host: ${sanitizeSingleLineText(pendingReq.ssh_host_hint || "server")}`
                          : pendingReq.kind === "ssh"
                            ? `SSH Knock: ${sanitizeSingleLineText(pendingReq.ssh_device_name || "New device")}`
                            : "Pending device"}
                      </div>
                      <div className="font-mono text-xs text-[#A3ACB6] truncate">
                        {sanitizeSingleLineText(pendingReq.ip)} · {sanitizeSingleLineText(pendingReq.user_agent)}
                      </div>
                    </div>
                  </div>
                  <div className="glass-well rounded-md px-3 py-2 text-center space-y-1">
                    <div className="text-xs text-[#A3ACB6]">Does your screen match?</div>
                    <div className="font-mono text-lg text-[#4BE277] tracking-widest tabular-nums">
                      {sanitizeSingleLineText(pendingReq.user_code)}
                    </div>
                    <div className="border-t border-[#29313A] pt-1 font-mono text-xs text-[#DAE3EE]">
                      {sanitizeSingleLineText(pendingReq.confirmation_phrase)}
                    </div>
                    {(pendingReq.kind === "ssh" || pendingReq.kind === "ssh_host") && pendingReq.ssh_fingerprint && (
                      <div className="border-t border-[#29313A] pt-1 font-mono text-[11px] text-[#A3ACB6] break-all">
                        {sanitizeSingleLineText(pendingReq.ssh_fingerprint)}
                      </div>
                    )}
                  </div>
                </section>

                {pendingReq.kind === "ssh_host" ? (
                  <div className="space-y-3">
                    <div className="text-xs text-[#A3ACB6]">
                      Review and edit the detected server settings below, then confirm with your 2FA code to save.
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="enrollSlug" className="block text-xs text-[#A3ACB6] mb-1">Host alias (slug)</label>
                        <input
                          id="enrollSlug"
                          required
                          value={enrollSlug}
                          onChange={(e) => setEnrollSlug(e.target.value)}
                          placeholder="home-devbox"
                          className="ui-input w-full px-3 py-2 text-xs font-mono"
                        />
                      </div>
                      <div>
                        <label htmlFor="enrollPort" className="block text-xs text-[#A3ACB6] mb-1">SSH Port</label>
                        <input
                          id="enrollPort"
                          type="number"
                          min={1}
                          max={65535}
                          value={enrollPort}
                          onChange={(e) => setEnrollPort(e.target.value)}
                          className="ui-input w-full px-3 py-2 text-xs font-mono"
                        />
                      </div>
                    </div>
                    <div>
                      <label htmlFor="enrollHostname" className="block text-xs text-[#A3ACB6] mb-1">Hostname or IP</label>
                      <input
                        id="enrollHostname"
                        required
                        value={enrollHostname}
                        onChange={(e) => setEnrollHostname(e.target.value)}
                        className="ui-input w-full px-3 py-2 text-xs font-mono"
                      />
                    </div>
                    <div>
                      <label htmlFor="enrollAllowedUsers" className="block text-xs text-[#A3ACB6] mb-1">
                        Allowed users (comma-separated, never root/administrator)
                      </label>
                      <input
                        id="enrollAllowedUsers"
                        required
                        value={enrollAllowedUsers}
                        onChange={(e) => setEnrollAllowedUsers(e.target.value)}
                        placeholder="deploy, ubuntu"
                        className="ui-input w-full px-3 py-2 text-xs font-mono"
                      />
                    </div>
                    {(() => {
                      const nowSec = Math.floor(Date.now() / 1000);
                      const unexpiredDevices = devices.filter(
                        (d) => !d.revoked_at && (!d.expires_at || d.expires_at > nowSec),
                      );
                      return (
                        <div className="glass-well rounded-xl p-3 space-y-1.5">
                          <div className="text-xs font-semibold text-[#DAE3EE]">
                            Paired devices that can knock to this host ({unexpiredDevices.length})
                          </div>
                          {unexpiredDevices.length === 0 ? (
                            <div className="text-[11px] text-[#A3ACB6]">
                              Any machine with the NoOops CLI can knock and request approval from your phone.
                            </div>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {unexpiredDevices.map((d) => (
                                <span
                                  key={d.id}
                                  className="rounded-md bg-[#222B33] border border-[#29313A] px-2 py-0.5 text-[11px] text-[#DAE3EE]"
                                >
                                  {sanitizeSingleLineText(d.name)}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                ) : pendingReq.kind === "ssh" ? (
                  <div className="space-y-4">
                    <section className="space-y-2">
                      <label htmlFor="approveSshHost" className="block text-sm font-semibold">
                        Target SSH Host
                      </label>
                      {sshHostsLoadErr ? (
                        <Notice tone="error" role="alert">
                          Could not load SSH hosts ({sshHostsLoadErr}). Click <strong>Find request</strong> above to retry.
                        </Notice>
                      ) : approveSshHosts.length === 0 ? (
                        <Notice>
                          No SSH hosts registered yet. Scroll down to <strong>Your servers (SSH)</strong> on this page to register one first.
                        </Notice>
                      ) : (
                        <Dropdown
                          id="approveSshHost"
                          mono
                          value={selectedSshHostId}
                          options={approveSshHosts.map((h) => ({ value: h.id, label: `${h.slug} (${h.hostname}:${h.port})` }))}
                          onChange={(nextId) => {
                            setSelectedSshHostId(nextId);
                            const nextHost = approveSshHosts.find((h) => h.id === nextId);
                            if (nextHost && !nextHost.allowed_users.includes(selectedSshUser)) {
                              setSelectedSshUser(nextHost.allowed_users[0] ?? "");
                            }
                          }}
                          className="w-full px-3 py-2.5 text-xs"
                        />
                      )}
                    </section>

                    {selectedSshHostId && (() => {
                      const hostObj = approveSshHosts.find((h) => h.id === selectedSshHostId);
                      if (!hostObj) return null;
                      return (
                        <section className="space-y-2">
                          <label htmlFor="approveSshUser" className="block text-sm font-semibold">
                            Allowed user (root / administrator blocked)
                          </label>
                          <Dropdown
                            id="approveSshUser"
                            mono
                            value={selectedSshUser}
                            options={hostObj.allowed_users.map((u) => ({ value: u, label: u }))}
                            onChange={setSelectedSshUser}
                            className="w-full px-3 py-2.5 text-xs"
                          />
                        </section>
                      );
                    })()}

                    <section className="@container space-y-1.5">
                      <div className="text-sm font-semibold">How long should SSH access last?</div>
                      <div className="glass-well rounded-lg p-1.5 grid gap-1.5 grid-cols-3 @min-[28rem]:grid-cols-4">
                        {[
                          ["24h", 24 * 3600],
                          ["7d", 7 * 86400],
                          ["30d", 30 * 86400],
                          ["Until revoked", null],
                        ].map(([label, secs]) => (
                          <button
                            type="button"
                            key={String(label)}
                            aria-pressed={sshTtlSeconds === secs}
                            onClick={() => setSshTtlSeconds(secs as number | null)}
                            className={`min-h-11 min-w-0 px-2 py-2 rounded-sm text-xs border transition wrap-anywhere last:col-span-full @min-[28rem]:last:col-span-1 ${
                              sshTtlSeconds === secs
                                ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                                : "border-transparent text-[#A3ACB6] hover:bg-[#182028]"
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </section>
                  </div>
                ) : (
                <>
                <section className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold">Choose which keys it can use</span>
                    <span className="font-mono text-xs px-2.5 py-0.5 rounded-full bg-[#222B33] border border-[#29313A] text-[#A3ACB6] tabular-nums">
                      {grantedScopes.length} selected
                    </span>
                  </div>
                  <p className="text-xs text-[#A3ACB6]">A hijacked agent can use granted permissions without seeing the keys. Limit allowed services, presets, and provider-side scopes, and never paste revealed keys into an agent chat.</p>
                  <div className="relative flex items-center">
                    <Search className="w-4 h-4 text-[#A3ACB6] absolute left-3 pointer-events-none" />
                    <input
                      type="search"
                      aria-label="Filter accounts, organizations or repositories"
                      value={scopeFilter}
                      onChange={(e) => setScopeFilter(e.target.value)}
                      placeholder="Filter accounts, orgs, or repos..."
                      className="w-full pl-9 pr-3 py-2 rounded bg-[#060F16]/90 border border-[#29313A] text-xs focus:border-[#4BE277]"
                    />
                  </div>
                  <div className="glass-well rounded-xl divide-y divide-[#29313A] p-3 space-y-2">
                    {!showAllScopesOpt && !grantedScopes.includes("*") ? (
                      <button
                        type="button"
                        onClick={() => setShowAllScopesOpt(true)}
                        className="text-left text-[11px] text-[#A3ACB6] hover:text-[#FFB95F] py-1"
                      >
                        Show the option to use keys across all projects
                      </button>
                    ) : (
                      <label className="flex items-center gap-2 text-xs text-[#FFB95F] min-h-[36px]">
                        <input
                          type="checkbox"
                          checked={grantedScopes.includes("*")}
                          onChange={() => toggleScope("*")}
                          className="rounded-sm bg-[#060F16] border-[#5A626C]"
                        />
                        All organizations and repositories
                      </label>
                    )}
                    {orgs
                      .filter((o) => o.slug.toLowerCase().includes(scopeFilter.toLowerCase()))
                      .map((o) => (
                        <div key={o.id} className="space-y-1 pt-2">
                          <label className="flex items-center gap-2 text-xs font-semibold min-h-[32px]">
                            <input
                              type="checkbox"
                              checked={grantedScopes.includes(o.slug)}
                              onChange={() => toggleScope(o.slug)}
                              className="rounded-sm bg-[#060F16] border-[#5A626C]"
                            />
                            {o.slug} {o.is_folders ? "(My folders)" : o.is_personal ? "(Personal)" : "(Org)"}
                          </label>
                          {repos
                            .filter((r) => r.org_id === o.id)
                            .map((r) => {
                              const key = `${o.slug}/${r.name}`;
                              return (
                                <label
                                  key={r.id}
                                  className="flex items-center gap-2 text-xs text-[#A3ACB6] pl-5 min-h-[32px] font-mono"
                                >
                                  <input
                                    type="checkbox"
                                    checked={grantedScopes.includes(key)}
                                    onChange={() => toggleScope(key)}
                                    className="rounded-sm bg-[#060F16] border-[#5A626C]"
                                  />
                                  {key}
                                </label>
                              );
                            })}
                        </div>
                      ))}
                  </div>
                </section>

                <section className="@container space-y-1.5">
                  <div className="text-sm font-semibold">How long should it stay paired?</div>
                  <div className="glass-well rounded-lg p-1.5 grid gap-1.5 grid-cols-4 @min-[34rem]:grid-cols-5">
                    {[
                      ["2h", 2 * 3600],
                      ["8h", 8 * 3600],
                      ["7d", 7 * 86400],
                      ["30d", 30 * 86400],
                      ["Until revoked", null],
                    ].map(([label, secs]) => (
                      <button
                        type="button"
                        key={String(label)}
                        aria-pressed={ttlSeconds === secs}
                        onClick={() => setTtlSeconds(secs as number | null)}
                        className={`min-h-11 min-w-0 px-2 py-2 rounded-sm text-xs border transition wrap-anywhere last:col-span-full @min-[34rem]:last:col-span-1 ${
                          ttlSeconds === secs
                            ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                            : "border-transparent text-[#A3ACB6] hover:bg-[#182028]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </section>

                <section className="@container space-y-1.5">
                  <div className="text-sm font-semibold">Call cap (optional)</div>
                  <p className="text-xs text-[#A3ACB6]">This limits requests. Your provider may charge different amounts for each one.</p>
                  <div className="glass-well rounded-lg p-1.5 grid gap-1.5 grid-cols-2 @min-[34rem]:grid-cols-5">
                    {[
                      ["Unlimited", null],
                      ["50 calls", 50],
                      ["200 calls", 200],
                      ["500 calls", 500],
                      ["1,000 calls", 1000],
                    ].map(([label, cap]) => (
                      <button
                        type="button"
                        key={String(label)}
                        aria-pressed={approveMaxCalls === cap}
                        onClick={() => setApproveMaxCalls(cap as number | null)}
                        className={`min-h-11 min-w-0 px-2 py-2 rounded-lg text-xs border transition wrap-anywhere first:col-span-full @min-[34rem]:first:col-span-1 ${
                          approveMaxCalls === cap
                            ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                            : "border-transparent text-[#A3ACB6] hover:bg-[#182028]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </section>

                <section className="@container space-y-1.5">
                  <div className="text-sm font-semibold">Policy preset</div>
                  <p className="text-xs text-[#A3ACB6]">Control which HTTP methods this device can send through the proxy.</p>
                  <div className="glass-well rounded-lg p-1.5 grid gap-1.5 grid-cols-1 @min-[32rem]:grid-cols-3">
                    {([
                      ["developer", "Developer (no DELETE)"],
                      ["read-only", "Read-only (GET only)"],
                      ["full", "Full access"],
                    ] as const).map(([val, label]) => (
                      <button
                        type="button"
                        key={val}
                        aria-pressed={approvePolicyPreset === val}
                        onClick={() => setApprovePolicyPreset(val)}
                        className={`min-h-11 min-w-0 px-2 py-2 rounded-lg text-xs border transition wrap-anywhere ${
                          approvePolicyPreset === val
                            ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                            : "border-transparent text-[#A3ACB6] hover:bg-[#182028]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  {approvePolicyPreset === "full" && (
                    <p role="note" className="rounded-lg border border-[#FFB95F]/40 bg-[#222B33] px-3 py-2 text-xs text-[#FFB95F]">
                      Caution: Full access allows DELETE and destructive endpoints across granted scopes, subject to your active approval rules.
                    </p>
                  )}
                </section>

                <section className="@container space-y-1.5">
                  <div className="text-sm font-semibold">Daily call limit (optional)</div>
                  <p className="text-xs text-[#A3ACB6]">Resets automatically at 00:00 UTC each day.</p>
                  <div className="glass-well rounded-lg p-1.5 grid gap-1.5 grid-cols-2 @min-[34rem]:grid-cols-5">
                    {([
                      ["Unlimited", null],
                      ["25/day", 25],
                      ["100/day", 100],
                      ["250/day", 250],
                      ["500/day", 500],
                    ] as const).map(([label, limit]) => (
                      <button
                        type="button"
                        key={label}
                        aria-pressed={approveDailyLimit === limit}
                        onClick={() => setApproveDailyLimit(limit)}
                        className={`min-h-11 min-w-0 px-2 py-2 rounded-lg text-xs border transition wrap-anywhere first:col-span-full @min-[34rem]:first:col-span-1 ${
                          approveDailyLimit === limit
                            ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                            : "border-transparent text-[#A3ACB6] hover:bg-[#182028]"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </section>

                {!requestedSigner && (
                  <section className="space-y-1.5">
                    <label htmlFor="approveSpend" className="block text-sm font-semibold">Daily spend cap (USD, optional)</label>
                    <input id="approveSpend" type="number" min="0" step="0.01" max="9007199254.74"
                      inputMode="decimal" value={approveSpendUsd} onChange={(e) => setApproveSpendUsd(e.target.value)}
                      placeholder="Leave empty for no cap" aria-describedby="approveSpendHint"
                      className="ui-input w-full px-3 py-2 text-xs font-mono tabular-nums" />
                    <p id="approveSpendHint" className="text-xs text-ink-secondary">
                      Applies to metered proxy calls from the first request. Zero blocks them. Resets at midnight UTC.
                      Actual charges can exceed estimates. Set provider limits too.
                    </p>
                  </section>
                )}

                <section className="space-y-1.5">
                  <label htmlFor="approveAllowedServices" className="block text-sm font-semibold">
                    {requestedSigner ? `OpenFace signing key (${requestedSigner})` : "Allowed services (optional)"}
                  </label>
                  <input
                    id="approveAllowedServices"
                    readOnly={!!requestedSigner}
                    type="text"
                    value={approveAllowedServices}
                    onChange={(e) => setApproveAllowedServices(e.target.value)}
                    placeholder="e.g. openai, github (empty = all services)"
                    className="ui-input w-full px-3 py-2 text-xs font-mono"
                  />
                </section>
                {!requestedSigner && <GitHubRepoRestriction checked={approveRepoOnly} onChange={setApproveRepoOnly} />}
                <section className="glass-well rounded-lg p-3 space-y-1 text-xs break-words" aria-label="Review device access">
                  <h4 className="font-semibold">Review device access</h4>
                  <p>{formatPolicyLabel(approvePolicyPreset)} · {grantedScopes.includes("*") ? "All scopes" : grantedScopes.join(", ") || "No scopes selected"}</p>
                  <p>{parseAllowedServicesInput(approveAllowedServices)?.join(", ") ?? "All services"} · {approveMaxCalls ?? "Unlimited"} total calls · {approveDailyLimit ?? "Unlimited"} calls per day</p>
                  {!requestedSigner && <>
                    {approveRepoOnly && <p>GitHub REST paths restricted to the selected repository</p>}
                    <p>{approveSpendUsd ? `$${approveSpendUsd} daily metered spend cap` : "No daily spend cap"}</p>
                    <p className="text-warn">A project selects a key. Limit the key’s permissions at the provider too, especially which repositories it can access.</p>
                  </>}
                </section>
                </>
                )}

                <div className="space-y-3 pt-2 border-t border-[#29313A]">
                  <div>
                    <label htmlFor="approveTotp" className="block text-xs text-[#A3ACB6] mb-1">
                      6-digit authenticator code (TOTP)
                    </label>
                    <input
                      id="approveTotp"
                      autoComplete="one-time-code"
                      value={approveTotp}
                      onChange={(e) => setApproveTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                      inputMode="numeric"
                      placeholder="000 000"
                      className="ui-code-input w-full py-3 focus:border-[#FFB95F]"
                      required
                    />
                  </div>
                  <button
                    disabled={
                      (pendingReq.kind === "ssh_host"
                        ? !enrollSlug.trim() || !enrollHostname.trim() || !enrollAllowedUsers.trim()
                        : pendingReq.kind === "ssh"
                          ? !selectedSshHostId || !selectedSshUser
                          : grantedScopes.length === 0) ||
                      approvingDevice ||
                      denyingDevice ||
                      approveTotp.length !== 6
                    }
                    className="w-full min-h-[48px] rounded-lg bg-[#22C55E] hover:bg-[#4BE277] text-[#002B10] disabled:opacity-40 text-sm font-semibold"
                  >
                    {approvingDevice
                      ? "Approving..."
                      : pendingReq.kind === "ssh_host"
                        ? "Confirm & Register Host"
                        : pendingReq.kind === "ssh"
                          ? "Approve SSH Access"
                          : "Approve Device"}
                  </button>
                  <button
                    type="button"
                    disabled={approvingDevice || denyingDevice}
                    onClick={async () => {
                      if (!pendingReq || approvingDeviceRef.current || denyingDevice) return;
                      setDenyingDevice(true);
                      setErr("");
                      try {
                        await api("/api/device/deny", {
                          method: "POST",
                          body: JSON.stringify({ user_code: pendingReq.user_code }),
                        });
                        setPendingReq(null);
                        setPairCode("");
                        setApproveTotp("");
                        setDenyMsg("Request denied. No access was granted.");
                        clearCodeQueryParam();
                      } catch (e) {
                        setErr(e instanceof Error ? e.message : "Failed to deny request");
                      } finally {
                        setDenyingDevice(false);
                      }
                    }}
                    className="w-full min-h-[44px] rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] disabled:opacity-40 text-sm"
                  >
                    {denyingDevice ? "Denying..." : "Deny"}
                  </button>
                </div>
              </form>
            )}
          </div>
          <div className="glass-panel rounded-xl p-4 sm:p-5 lg:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#29313A] pb-4">
              <div className="min-w-0">
                <div className="order-2 lg:order-3 flex items-center gap-2">
                  <h2 className="font-headline text-xl text-[#DAE3EE]">Your devices</h2>
                  <span className="shrink-0 whitespace-nowrap font-mono text-xs px-2.5 py-0.5 rounded-full bg-[#222B33] text-[#DAE3EE] tabular-nums">
                    {activeDeviceCount}
                  </span>
                </div>
                <p className="text-xs text-[#A3ACB6]">
                  These can use the keys you allowed. Lost one? Revoke it and it stops working at once.
                </p>
              </div>
              {confirmRevokeAll ? (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (revokingAllDevices || revokeAllTotp.length !== 6) return;
                    setRevokingAllDevices(true);
                    setErr("");
                    try {
                      await api("/api/devices/revoke-all", {
                        method: "POST",
                        body: JSON.stringify({ totp_code: revokeAllTotp }),
                      });
                      setConfirmRevokeAll(false);
                      setRevokeAllTotp("");
                      setConfirmRevokeDeviceId(null);
                      await loadAll();
                    } catch (ex) {
                      setErr(ex instanceof Error ? ex.message : "Failed to revoke all devices");
                    } finally {
                      setRevokingAllDevices(false);
                    }
                  }}
                  className="flex flex-wrap items-center gap-2 self-start sm:self-auto shrink-0"
                  aria-label="Confirm revoke all devices"
                >
                  <span className="text-xs text-[#FFB4AB]">Enter 6-digit code to revoke all devices:</span>
                  <input
                    aria-label="6-digit authenticator code to revoke all devices"
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    value={revokeAllTotp}
                    onChange={(e) => setRevokeAllTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000 000"
                    className="ui-code-input w-32 py-1.5 text-xs focus:border-[#FFB4AB]"
                    required
                  />
                  <button
                    type="submit"
                    disabled={revokingAllDevices || revokeAllTotp.length !== 6}
                    className="ui-btn-danger px-3 py-1.5 text-xs disabled:opacity-50"
                  >
                    {revokingAllDevices ? "Revoking…" : "Confirm"}
                  </button>
                  <button
                    type="button"
                    disabled={revokingAllDevices}
                    onClick={() => {
                      setConfirmRevokeAll(false);
                      setRevokeAllTotp("");
                    }}
                    className="ui-btn-secondary px-3 py-1.5 text-xs"
                  >
                    Cancel
                  </button>
                </form>
              ) : activeDeviceCount > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setErr("");
                    setRevokeAllTotp("");
                    setConfirmRevokeAll(true);
                  }}
                  className="ui-btn-danger w-full sm:w-auto px-3.5 py-2 text-xs text-center"
                >
                  Panic: Revoke All Devices
                </button>
              )}
            </div>

            <div role="region" aria-label="Paired devices" tabIndex={0} className="lg:glass-well lg:rounded-xl overflow-hidden lg:overflow-x-auto">
              {devices.filter((d) => !d.revoked_at).length === 0 ? (
                <p className="text-sm text-[#A3ACB6] py-10 px-4 text-center">{pairing ? "Waiting for the device to connect…" : "No devices yet. Connect one with the box above."}</p>
              ) : (
                <table aria-label="Paired devices" className="block w-full lg:table text-left border-collapse">
                  <thead className="hidden lg:table-header-group bg-[#182028] border-b border-[#29313A]">
                    <tr>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">Device Name</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">Granted Scopes</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">IP Address</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">Last Seen</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">Status</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6]">Calls</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-[#A3ACB6] text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="block space-y-3 lg:space-y-0 lg:table-row-group lg:divide-y lg:divide-[#29313A]">
                    {devices
                      .filter((d) => !d.revoked_at)
                      .map((d) => {
                        const scopes = (JSON.parse(d.scopes_json) as string[]).map(sanitizeSingleLineText);
                        const safeDeviceName = sanitizeSingleLineText(d.name);
                        const isOpen = inspectDevice?.id === d.id;
                        return (
                          <Fragment key={d.id}>
                            <tr key={d.id} className="block rounded-xl glass-well p-3.5 space-y-3 lg:rounded-none lg:border-0 lg:bg-transparent lg:p-0 lg:space-y-0 lg:table-row lg:hover:bg-[#222B33]/70">
                              <td className="block lg:table-cell lg:px-4 lg:py-3.5">
                                <div className="flex items-center justify-between gap-2.5">
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    <div className="w-8 h-8 rounded-lg bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 overflow-hidden text-[#4BE277]">
                                      <DeviceOsIcon os={d.os} deviceName={safeDeviceName} className="w-4 h-4" />
                                    </div>
                                    <span className="text-sm font-semibold truncate">{safeDeviceName}</span>
                                    {(d.quiet_deny_until ?? 0) > Date.now() / 1000 && (
                                      <span title="Risky requests from this device are blocked without asking. Resume it under Approvals." className="shrink-0 rounded-md bg-[#222B33] px-2 py-0.5 text-xs text-[#FFB95F]">Paused</span>
                                    )}
                                  </div>
                                  <span className="lg:hidden font-mono text-xs px-2.5 py-0.5 rounded-full border bg-[#4BE277]/10 border-[#4BE277]/35 text-[#4BE277] shrink-0">
                                    {d.expires_at
                                      ? `Until ${formatDateIntl(d.expires_at * 1000, unitSystem)}`
                                      : "Until revoked"}
                                  </span>
                                </div>
                              </td>
                              <td className="block lg:hidden">
                                <div className="rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2.5 space-y-2 text-xs">
                                  <div className="flex items-center justify-between gap-2">
                                    <div className="min-w-0 truncate text-[#A3ACB6]">
                                      Access:{" "}
                                      {scopes.includes("*") ? (
                                        <strong className="font-medium text-[#4BE277]">All API keys</strong>
                                      ) : (
                                        <strong className="font-normal text-[#DAE3EE]" title={scopes.join(", ")}>
                                          <span className="font-mono font-medium text-[#4BE277]">
                                            {scopes.length} scope{scopes.length === 1 ? "" : "s"}
                                          </span>
                                          <span className="text-[#A3ACB6]"> · {scopes.join(", ")}</span>
                                        </strong>
                                      )}
                                    </div>
                                    <span className="font-mono text-[#DAE3EE] tabular-nums shrink-0">
                                      {d.max_calls ? `${d.calls_used ?? 0}/${d.max_calls} calls` : `${d.calls_used ?? 0} calls`}
                                      {d.daily_call_limit ? ` · ${getTodayDailyCalls(d)}/${d.daily_call_limit}/d` : ""}
                                    </span>
                                  </div>
                                  <div className="pt-2 border-t border-[#29313A]/70 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[#A3ACB6]">
                                    <span>
                                      IP: <span className="font-mono text-[#DAE3EE] tabular-nums">{d.last_ip}</span>
                                    </span>
                                    <span>
                                      Seen: <span className="font-mono text-[#DAE3EE] tabular-nums">{formatDateTime24(d.last_seen_at * 1000, false, unitSystem)}</span>
                                    </span>
                                    {((d.policy_preset && d.policy_preset !== "full") || d.allowed_services_json) && (
                                      <span className="text-[#FFDDB8]">
                                        {d.policy_preset && d.policy_preset !== "full"
                                          ? formatPolicyLabel(d.policy_preset)
                                          : "Scoped services"}
                                      </span>
                                    )}
                                  </div>
                                </div>
                              </td>
                              <td className="hidden lg:table-cell lg:px-4 lg:py-3.5">
                                {scopes.includes("*") ? (
                                  <span className="text-xs font-medium text-[#4BE277] whitespace-nowrap">
                                    All API keys
                                  </span>
                                ) : (
                                  <div className="text-xs truncate max-w-[240px] whitespace-nowrap" title={scopes.join(", ")}>
                                    <span className="font-mono text-[#DAE3EE] tabular-nums">
                                      {scopes.length} scope{scopes.length === 1 ? "" : "s"}
                                    </span>
                                    <span className="text-[#A3ACB6]"> · {scopes.join(", ")}</span>
                                  </div>
                                )}
                              </td>
                              <td className="hidden lg:table-cell lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap">
                                {d.last_ip}
                              </td>
                              <td className="hidden lg:table-cell lg:px-4 lg:py-3.5 text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap">
                                {formatDateTime24(d.last_seen_at * 1000, false, unitSystem)}
                              </td>
                              <td className="hidden lg:table-cell lg:px-4 lg:py-3.5 whitespace-nowrap">
                                <div className="inline-flex items-center gap-1.5 whitespace-nowrap">
                                  <span className="font-mono text-xs px-2 py-0.5 rounded-full border bg-[#4BE277]/10 border-[#4BE277]/35 text-[#4BE277] whitespace-nowrap">
                                    {d.expires_at
                                      ? `Until ${formatDateIntl(d.expires_at * 1000, unitSystem)}`
                                      : "Until revoked"}
                                  </span>
                                  {((d.policy_preset && d.policy_preset !== "full") || d.allowed_services_json) && (
                                    <span
                                      title={`${formatPolicyLabel(d.policy_preset)}${d.allowed_services_json ? ` · ${formatAllowedServicesText(d.allowed_services_json)}` : ""}`}
                                      className={`font-mono text-xs px-2 py-0.5 rounded-full border whitespace-nowrap ${
                                        d.policy_preset === "read-only"
                                          ? "bg-[#FFB95F]/15 border-[#FFB95F]/35 text-[#FFDDB8]"
                                          : "bg-[#222B33] border-[#5A626C] text-[#DAE3EE]"
                                      }`}
                                    >
                                      {d.policy_preset && d.policy_preset !== "full"
                                        ? formatPolicyLabel(d.policy_preset)
                                        : "Scoped"}
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td className="hidden lg:table-cell lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap">
                                {d.max_calls ? `${d.calls_used ?? 0}/${d.max_calls}` : `${d.calls_used ?? 0}`}
                                {d.daily_call_limit ? ` · ${getTodayDailyCalls(d)}/${d.daily_call_limit}/d` : " calls"}
                              </td>
                              <td className="block lg:table-cell lg:px-4 lg:py-3.5">
                                <div className="grid grid-cols-2 lg:flex items-center lg:justify-end gap-2 lg:gap-1.5">
                                  <button
                                    aria-label={`${isOpen ? "Close" : "Manage"} ${safeDeviceName}`}
                                    aria-expanded={isOpen}
                                    type="button"
                                    onClick={() => {
                                      if (isOpen) {
                                        setInspectDevice(null);
                                        setCreatedTrap(null);
                                        setTrapTokens([]);
                                        setTrapError("");
                                      } else {
                                        setInspectDevice(d);
                                        setEditDevName(d.name);
                                        setEditDevScopes(scopes);
                                        setEditDevTtl("keep");
                                        setEditDevMaxCalls("keep");
                                        setEditDevPolicyPreset(d.policy_preset ?? "full");
                                        setEditDevDailyLimit("keep");
                                        setEditRepoOnly(d.github_repo_only === 1);
                                        setEditDevDailySpendUsd(
                                          d.daily_spend_limit_micro_usd != null
                                            ? String(d.daily_spend_limit_micro_usd / 1_000_000)
                                            : "",
                                        );
                                        setEditDevSpendTotp("");
                                        setEditDevAllowedServices(formatAllowedServicesText(d.allowed_services_json));
                                        setEditDevResetCalls(false);
                                        setCreatedTrap(null);
                                        setTrapLabel("");
                                        setTrapError("");
                                        setTrapTokens([]);
                                        setTrapLoading(true);
                                        void api<{ decoys: TrapTokenRow[] }>(`/api/devices/${encodeURIComponent(d.id)}/decoys`)
                                          .then((res) => setTrapTokens(res.decoys ?? []))
                                          .catch((ex) => setTrapError(ex instanceof Error ? ex.message : "Could not load trap tokens."))
                                          .finally(() => setTrapLoading(false));
                                      }
                                    }}
                                    className={`min-h-[40px] lg:min-h-0 lg:h-7 px-2.5 rounded-lg lg:rounded border text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 transition ${
                                      isOpen
                                        ? "bg-[#4BE277]/15 border-[#4BE277]/50 text-[#4BE277]"
                                        : "bg-[#222B33] border-[#29313A] hover:bg-[#313A43]"
                                    }`}
                                  >
                                    <SlidersHorizontal className="w-3.5 h-3.5" /> {isOpen ? "Close" : "Manage"}
                                  </button>
                                  {confirmRevokeDeviceId === d.id ? (
                                    <div className="col-span-2 lg:col-span-1 inline-flex items-center justify-end gap-1.5" role="group" aria-label={`Confirm revoke ${safeDeviceName}`}>
                                      <span className="text-xs text-[#FFB4AB]">Sure?</span>
                                      <button
                                        type="button"
                                        disabled={revokingDeviceId === d.id}
                                        aria-label={`Confirm revoke ${safeDeviceName}`}
                                        onClick={async () => {
                                          if (revokingDeviceId) return;
                                          setRevokingDeviceId(d.id);
                                          setErr("");
                                          try {
                                            await api(`/api/devices/${encodeURIComponent(d.id)}`, { method: "DELETE" });
                                            setConfirmRevokeDeviceId(null);
                                            if (isOpen) setInspectDevice(null);
                                            await loadAll();
                                          } catch (ex) {
                                            setErr(ex instanceof Error ? ex.message : "Failed to revoke device");
                                          } finally {
                                            setRevokingDeviceId(null);
                                          }
                                        }}
                                        className="ui-btn-danger min-h-[40px] lg:min-h-0 lg:h-7 px-2.5 text-xs disabled:opacity-50"
                                      >
                                        {revokingDeviceId === d.id ? "Revoking..." : "Yes"}
                                      </button>
                                      <button
                                        type="button"
                                        disabled={revokingDeviceId === d.id}
                                        onClick={() => setConfirmRevokeDeviceId(null)}
                                        className="ui-btn-secondary min-h-[40px] lg:min-h-0 lg:h-7 px-2.5 text-xs"
                                      >
                                        No
                                      </button>
                                    </div>
                                  ) : (
                                    <button
                                      type="button"
                                      aria-label={`Revoke ${safeDeviceName}`}
                                      onClick={() => setConfirmRevokeDeviceId(d.id)}
                                      className="min-h-[40px] lg:min-h-0 lg:h-7 px-2.5 rounded-lg lg:rounded bg-[#182028] border border-[#29313A] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6] text-xs inline-flex items-center justify-center whitespace-nowrap shrink-0"
                                    >
                                      Revoke
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                            {isOpen && (() => {
                              const spendUsedMicro = getTodayDailySpendMicroUsd(d);
                              const existingSpendCap = d.daily_spend_limit_micro_usd ?? null;
                              const spendRaw = editDevDailySpendUsd.trim();
                              const spendParsedNum = spendRaw === "" ? null : Number(spendRaw);
                              const spendInputValid = spendParsedNum === null || (Number.isFinite(spendParsedNum) && spendParsedNum >= 0);
                              const nextSpendCapMicro = spendParsedNum === null || !Number.isFinite(spendParsedNum)
                                ? null
                                : Math.round(spendParsedNum * 1_000_000);
                              const spendCapChanged = spendInputValid && nextSpendCapMicro !== existingSpendCap;
                              const spendNeedsTotp = existingSpendCap !== null && spendCapChanged && (nextSpendCapMicro === null || nextSpendCapMicro > existingSpendCap);
                              const scopesWidened =
                                (!scopes.includes("*") && editDevScopes.includes("*")) ||
                                editDevScopes.some((sc) => !scopes.includes(sc));
                              const policyWeakened = DEVICE_POLICY_RANK[editDevPolicyPreset] > DEVICE_POLICY_RANK[d.policy_preset ?? "full"];
                              const existingAllowedServices: string[] | null = (() => {
                                if (!d.allowed_services_json) return null;
                                try {
                                  const parsed = JSON.parse(d.allowed_services_json) as unknown;
                                  return Array.isArray(parsed)
                                    ? parsed.filter((s): s is string => typeof s === "string").map((s) => s.trim().toLowerCase()).filter(Boolean)
                                    : null;
                                } catch {
                                  return null;
                                }
                              })();
                              const nextAllowedServices = parseAllowedServicesInput(editDevAllowedServices);
                              const allowedServicesWidened = existingAllowedServices !== null && (
                                nextAllowedServices === null ||
                                nextAllowedServices.some((svc) => !existingAllowedServices.includes(svc))
                              );
                              const existingMaxCalls = d.max_calls ?? null;
                              const maxCallsWidened = editDevMaxCalls !== "keep" && existingMaxCalls !== null && (
                                editDevMaxCalls === null || editDevMaxCalls > existingMaxCalls
                              );
                              const existingDailyLimit = d.daily_call_limit ?? null;
                              const dailyCallLimitWidened = editDevDailyLimit !== "keep" && existingDailyLimit !== null && (
                                editDevDailyLimit === null || editDevDailyLimit > existingDailyLimit
                              );
                              const expiryExtended = editDevTtl !== "keep" && d.expires_at !== null && (
                                editDevTtl === null || Math.floor(Date.now() / 1000) + editDevTtl >= d.expires_at - 5
                              );
                              const deviceNeedsTotp =
                                (d.github_repo_only === 1 && !editRepoOnly) ||
                                scopesWidened ||
                                policyWeakened ||
                                allowedServicesWidened ||
                                maxCallsWidened ||
                                dailyCallLimitWidened ||
                                spendNeedsTotp ||
                                editDevResetCalls ||
                                expiryExtended;
                              return (
                              <tr key={`${d.id}-edit`} className="block lg:table-row bg-[#0B141C]/85">
                                <td colSpan={7} className="block lg:table-cell p-3 sm:p-4 space-y-4">
                                  <form
                                    onSubmit={async (e) => {
                                      e.preventDefault();
                                      if (!spendInputValid) {
                                        setErr("Enter a valid non-negative USD daily spend cap or leave blank.");
                                        return;
                                      }
                                      if (deviceNeedsTotp && editDevSpendTotp.length !== 6) {
                                        setErr("Enter your 6-digit authenticator code to confirm these device changes.");
                                        return;
                                      }
                                      setEditDevSaving(true);
                                      setErr("");
                                      try {
                                        const payload: {
                                          name: string;
                                          scopes: string[];
                                          ttl_seconds?: number | null;
                                          max_calls?: number | null;
                                          policy_preset: DevicePolicyPreset;
                                          daily_call_limit?: number | null;
                                          daily_spend_limit_micro_usd?: number | null;
                                          totp_code?: string;
                                          github_repo_only: boolean;
                                          allowed_services: string[] | null;
                                          reset_calls?: boolean;
                                        } = {
                                          name: editDevName.trim() || d.name,
                                          scopes: editDevScopes,
                                          policy_preset: editDevPolicyPreset,
                                          github_repo_only: editRepoOnly,
                                          allowed_services: nextAllowedServices,
                                        };
                                        if (editDevTtl !== "keep") {
                                          payload.ttl_seconds = editDevTtl;
                                        }
                                        if (editDevMaxCalls !== "keep") {
                                          payload.max_calls = editDevMaxCalls;
                                        }
                                        if (editDevDailyLimit !== "keep") {
                                          payload.daily_call_limit = editDevDailyLimit;
                                        }
                                        if (spendCapChanged) {
                                          payload.daily_spend_limit_micro_usd = nextSpendCapMicro;
                                        }
                                        if (editDevResetCalls) {
                                          payload.reset_calls = true;
                                        }
                                        if (deviceNeedsTotp) {
                                          payload.totp_code = editDevSpendTotp;
                                        }
                                        await api(`/api/devices/${encodeURIComponent(d.id)}`, {
                                          method: "PATCH",
                                          body: JSON.stringify(payload),
                                        });
                                        setEditDevSpendTotp("");
                                        setInspectDevice(null);
                                        await loadAll();
                                      } catch (ex) {
                                        setErr(ex instanceof Error ? ex.message : "Failed to update device");
                                      } finally {
                                        setEditDevSaving(false);
                                      }
                                    }}
                                    className="rounded-xl glass-well p-4 space-y-4"
                                  >
                                    <div className="rounded-lg border border-[#29313A] bg-[#060F16]/75 px-3 py-2.5 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
                                      <div>
                                        <span className="text-[#A3ACB6]">Policy: </span>
                                        <span className="font-mono text-[#DAE3EE]">{formatPolicyLabel(d.policy_preset)}</span>
                                      </div>
                                      <div>
                                        <span className="text-[#A3ACB6]">Daily limit: </span>
                                        <span className="font-mono text-[#DAE3EE] tabular-nums">
                                          {d.daily_call_limit
                                            ? `${Math.max(0, d.daily_call_limit - getTodayDailyCalls(d))} of ${d.daily_call_limit} left today`
                                            : `${getTodayDailyCalls(d)} today (Unlimited)`}
                                        </span>
                                      </div>
                                      <div>
                                        <span className="text-[#A3ACB6]">Daily spend (UTC): </span>
                                        <span className="font-mono text-[#DAE3EE] tabular-nums">
                                          {existingSpendCap !== null
                                            ? `${formatUsdMicro(Math.max(0, existingSpendCap - spendUsedMicro))} of ${formatUsdMicro(existingSpendCap)} left`
                                            : `${formatUsdMicro(spendUsedMicro)} (no cap)`}
                                        </span>
                                      </div>
                                      <div>
                                        <span className="text-[#A3ACB6]">Services: </span>
                                        <span className="font-mono text-[#DAE3EE]">
                                          {d.allowed_services_json ? formatAllowedServicesText(d.allowed_services_json) : "All services"}
                                        </span>
                                      </div>
                                      <div>
                                        <span className="text-[#A3ACB6]">Token storage: </span>
                                        <span className="font-mono text-[#DAE3EE]">{d.storage_backend || "Not reported"}</span>
                                      </div>
                                      <div>
                                        <span className="text-[#A3ACB6]">CLI version: </span>
                                        <span className="font-mono text-[#DAE3EE]">{d.cli_version || "Not reported"}</span>
                                      </div>
                                    </div>
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                      <div className="space-y-3">
                                        <div>
                                          <label htmlFor="editDevName" className="block text-xs text-[#A3ACB6] mb-1">Device Name</label>
                                          <input
                                            id="editDevName"
                                            value={editDevName}
                                            onChange={(e) => setEditDevName(e.target.value)}
                                            className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm focus:border-[#4BE277]"
                                            required
                                          />
                                        </div>
                                        <div>
                                          <div className="block text-xs text-[#A3ACB6] mb-1.5">Duration</div>
                                          <div className="grid grid-cols-3 gap-1.5 text-xs">
                                            {(
                                              [
                                                ["keep", "Keep current"],
                                                [3600, "1 hour"],
                                                [8 * 3600, "8 hours"],
                                                [24 * 3600, "24 hours"],
                                                [7 * 24 * 3600, "7 days"],
                                                [null, "Until revoked"],
                                              ] as const
                                            ).map(([val, label]) => (
                                              <button
                                                key={String(val)}
                                                type="button"
                                                aria-pressed={editDevTtl === val}
                                                onClick={() => setEditDevTtl(val)}
                                                className={`px-2 py-1.5 rounded-lg border text-xs transition ${
                                                  editDevTtl === val
                                                    ? "border-[#4BE277] bg-[#4BE277]/15 text-[#4BE277] font-medium"
                                                    : "border-[#29313A] bg-[#141C24] text-[#A3ACB6] hover:text-[#DAE3EE]"
                                                }`}
                                              >
                                                {label}
                                              </button>
                                            ))}
                                          </div>
                                        </div>
                                        <div>
                                          <div className="block text-xs text-[#A3ACB6] mb-1.5">Call cap ({d.calls_used ?? 0}{d.max_calls ? `/${d.max_calls}` : ""} used)</div>
                                          <div className="grid grid-cols-3 gap-1.5 text-xs">
                                            {(
                                              [
                                                ["keep", "Keep current"],
                                                [null, "Unlimited"],
                                                [50, "50 calls"],
                                                [200, "200 calls"],
                                                [500, "500 calls"],
                                                [1000, "1,000 calls"],
                                              ] as const
                                            ).map(([val, label]) => (
                                              <button
                                                key={String(val)}
                                                type="button"
                                                aria-pressed={editDevMaxCalls === val}
                                                onClick={() => setEditDevMaxCalls(val)}
                                                className={`px-2 py-1.5 rounded-lg border text-xs transition ${
                                                  editDevMaxCalls === val
                                                    ? "border-[#4BE277] bg-[#4BE277]/15 text-[#4BE277] font-medium"
                                                    : "border-[#29313A] bg-[#141C24] text-[#A3ACB6] hover:text-[#DAE3EE]"
                                                }`}
                                              >
                                                {label}
                                              </button>
                                            ))}
                                          </div>
                                        </div>
                                        <div>
                                          <div className="block text-xs text-[#A3ACB6] mb-1.5">
                                            Daily call limit ({getTodayDailyCalls(d)}{d.daily_call_limit ? `/${d.daily_call_limit}` : ""} used today)
                                          </div>
                                          <div className="grid grid-cols-3 gap-1.5 text-xs">
                                            {(
                                              [
                                                ["keep", "Keep current"],
                                                [null, "Unlimited"],
                                                [25, "25/day"],
                                                [100, "100/day"],
                                                [250, "250/day"],
                                                [500, "500/day"],
                                              ] as const
                                            ).map(([val, label]) => (
                                              <button
                                                key={String(val)}
                                                type="button"
                                                aria-pressed={editDevDailyLimit === val}
                                                onClick={() => setEditDevDailyLimit(val)}
                                                className={`px-2 py-1.5 rounded-lg border text-xs transition ${
                                                  editDevDailyLimit === val
                                                    ? "border-[#4BE277] bg-[#4BE277]/15 text-[#4BE277] font-medium"
                                                    : "border-[#29313A] bg-[#141C24] text-[#A3ACB6] hover:text-[#DAE3EE]"
                                                }`}
                                              >
                                                {label}
                                              </button>
                                            ))}
                                          </div>
                                          {((d.calls_used ?? 0) > 0 || (d.daily_calls_used ?? 0) > 0) && (
                                            <label className="mt-2 inline-flex items-center gap-2 text-xs text-[#A3ACB6] cursor-pointer">
                                              <input
                                                type="checkbox"
                                                checked={editDevResetCalls}
                                                onChange={(e) => setEditDevResetCalls(e.target.checked)}
                                              />
                                              Reset call counters to 0
                                            </label>
                                          )}
                                        </div>
                                        <div>
                                          <label htmlFor={`editDevSpend-${d.id}`} className="block text-xs text-[#A3ACB6] mb-1">
                                            Daily spend cap (USD, optional) -{" "}
                                            <span className="font-mono tabular-nums text-[#DAE3EE]">
                                              {existingSpendCap !== null
                                                ? `${formatUsdMicro(spendUsedMicro)} / ${formatUsdMicro(existingSpendCap)}`
                                                : `${formatUsdMicro(spendUsedMicro)} today`}
                                            </span>
                                          </label>
                                          <input
                                            id={`editDevSpend-${d.id}`}
                                            type="number"
                                            min="0"
                                            step="0.000001"
                                            max="9007199254.74"
                                            inputMode="decimal"
                                            value={editDevDailySpendUsd}
                                            onChange={(e) => setEditDevDailySpendUsd(e.target.value)}
                                            placeholder="Leave empty for no cap"
                                            className="ui-input w-full px-3 py-2 text-xs font-mono tabular-nums"
                                          />
                                        </div>
                                      </div>

                                      <div className="space-y-3">
                                        <div>
                                          <div className="block text-xs text-[#A3ACB6] mb-1.5">Policy preset</div>
                                          <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5 text-xs">
                                            {([
                                              ["full", "Full access"],
                                              ["developer", "Developer (no DELETE)"],
                                              ["read-only", "Read-only (GET only)"],
                                            ] as const).map(([val, label]) => (
                                              <button
                                                key={val}
                                                type="button"
                                                aria-pressed={editDevPolicyPreset === val}
                                                onClick={() => setEditDevPolicyPreset(val)}
                                                className={`px-2 py-1.5 rounded-lg border text-xs transition ${
                                                  editDevPolicyPreset === val
                                                    ? "border-[#4BE277] bg-[#4BE277]/15 text-[#4BE277] font-medium"
                                                    : "border-[#29313A] bg-[#141C24] text-[#A3ACB6] hover:text-[#DAE3EE]"
                                                }`}
                                              >
                                                {label}
                                              </button>
                                            ))}
                                          </div>
                                        </div>
                                        <div>
                                          <label htmlFor={`editDevServices-${d.id}`} className="block text-xs text-[#A3ACB6] mb-1">
                                            Allowed services (optional)
                                          </label>
                                          <input
                                            id={`editDevServices-${d.id}`}
                                            type="text"
                                            value={editDevAllowedServices}
                                            onChange={(e) => setEditDevAllowedServices(e.target.value)}
                                            placeholder="e.g. openai, github (empty = all services)"
                                            className="ui-input w-full px-3 py-2 text-xs font-mono"
                                          />
                                        </div>
                                        <div>
                                          <GitHubRepoRestriction checked={editRepoOnly} onChange={setEditRepoOnly} />
                                          <div className="block text-xs text-[#A3ACB6] mt-3 mb-1.5">Granted Scopes</div>
                                          <div className="max-h-40 overflow-y-auto space-y-1 rounded-lg border border-[#29313A]/80 bg-[#060F16]/60 p-2">
                                          {Array.from(
                                            new Set([
                                              "*",
                                              ...orgs.map((o) => o.slug),
                                              ...repos.map((r) => {
                                                const o = orgs.find((x) => x.id === r.org_id);
                                                return `${o?.slug ?? ""}/${r.name}`;
                                              }),
                                              ...editDevScopes,
                                            ]),
                                          )
                                            .filter(Boolean)
                                            .map((sc) => {
                                              const checked = editDevScopes.includes(sc);
                                              return (
                                                <label
                                                  key={sc}
                                                  className="flex items-center gap-2 px-2 py-1 rounded hover:bg-white/[0.04] cursor-pointer text-xs font-mono text-[#DAE3EE]"
                                                >
                                                  <input
                                                    type="checkbox"
                                                    checked={checked}
                                                    onChange={() =>
                                                      setEditDevScopes((prev) =>
                                                        prev.includes(sc)
                                                          ? prev.filter((x) => x !== sc)
                                                          : [...prev, sc],
                                                      )
                                                    }
                                                  />
                                                  <span className="truncate">{sc}</span>
                                                </label>
                                              );
                                            })}
                                          </div>
                                        </div>
                                      </div>
                                    </div>

                                    {deviceNeedsTotp && (
                                      <div className="rounded-lg border border-[#FFB95F]/40 bg-[#FFB95F]/10 p-3 flex flex-wrap items-center justify-between gap-3">
                                        <p className="text-xs text-[#FFB95F]">
                                          This change widens device access or raises limits. Enter your 6-digit authenticator code to confirm.
                                        </p>
                                        <input
                                          aria-label="6-digit authenticator code to confirm device changes"
                                          autoComplete="one-time-code"
                                          inputMode="numeric"
                                          placeholder="000 000"
                                          value={editDevSpendTotp}
                                          onChange={(e) => setEditDevSpendTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                                          className="ui-code-input w-36 py-1.5 text-xs focus:border-[#FFB95F]"
                                          required
                                        />
                                      </div>
                                    )}

                                    <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[#29313A] pt-3">
                                      {editDevScopes.length === 0 && (
                                        <span className="mr-auto text-xs text-[#FFB4AB]">Select at least one scope to save.</span>
                                      )}
                                      <button
                                        type="button"
                                        onClick={() => { setEditDevSpendTotp(""); setInspectDevice(null); }}
                                        className="ui-btn-secondary px-3 py-1.5 text-xs"
                                      >
                                        Cancel
                                      </button>
                                      <button
                                        type="submit"
                                        disabled={editDevSaving || editDevScopes.length === 0 || !spendInputValid || (deviceNeedsTotp && editDevSpendTotp.length !== 6)}
                                        className="ui-btn-primary px-4 py-1.5 text-xs disabled:opacity-50"
                                      >
                                        {editDevSaving ? "Saving..." : "Save Changes"}
                                      </button>
                                    </div>
                                  </form>

                                  <section aria-labelledby={`leak-trap-heading-${d.id}`} className="rounded-xl glass-well p-4 space-y-3">
                                    <div className="space-y-0.5">
                                      <h3 id={`leak-trap-heading-${d.id}`} className="text-sm font-semibold text-[#DAE3EE]">
                                        Leak trap tokens (canary)
                                      </h3>
                                      <p className="text-xs text-[#A3ACB6]">
                                        Create an optional trap token for this device. Any request that presents it immediately alerts you and revokes this device.
                                      </p>
                                    </div>

                                    <div className="flex flex-wrap items-center gap-2">
                                      <input
                                        aria-label="Leak trap label"
                                        type="text"
                                        value={trapLabel}
                                        onChange={(e) => setTrapLabel(e.target.value)}
                                        placeholder="Optional label (e.g. repo .env canary)"
                                        className="ui-input flex-1 min-w-[200px] px-3 py-1.5 text-xs"
                                      />
                                      <button
                                        type="button"
                                        disabled={trapBusy}
                                        onClick={async () => {
                                          setTrapBusy(true);
                                          setTrapError("");
                                          try {
                                            const res = await api<{ decoy: TrapTokenRow; token: string; trap_url: string }>(
                                              `/api/devices/${encodeURIComponent(d.id)}/decoys`,
                                              {
                                                method: "POST",
                                                body: JSON.stringify(trapLabel.trim() ? { label: trapLabel.trim() } : {}),
                                              },
                                            );
                                            setCreatedTrap({
                                              token: res.token,
                                              trap_url: res.trap_url,
                                              label: res.decoy?.label || trapLabel.trim() || "Leak trap",
                                            });
                                            setTrapLabel("");
                                            setTrapTokens((prev) => [res.decoy, ...prev]);
                                          } catch (ex) {
                                            setTrapError(ex instanceof Error ? ex.message : "Could not create leak trap token.");
                                          } finally {
                                            setTrapBusy(false);
                                          }
                                        }}
                                        className="ui-btn-secondary px-3 py-1.5 text-xs disabled:opacity-50"
                                      >
                                        {trapBusy ? "Creating…" : "Create leak trap"}
                                      </button>
                                    </div>

                                    {createdTrap && (
                                      <div role="status" className="rounded-lg border border-[#FFB95F]/40 bg-[#060F16] p-3 space-y-2 text-xs">
                                        <p className="text-[#FFB95F] font-medium">
                                          Copy now - this token is shown only once. Any use immediately revokes {safeDeviceName}.
                                        </p>
                                        <div className="space-y-1.5">
                                          <div className="flex flex-wrap items-center justify-between gap-2 rounded bg-[#141C24] px-2.5 py-1.5">
                                            <code className="font-mono text-[#DAE3EE] [overflow-wrap:anywhere]">{createdTrap.token}</code>
                                            <CopyButton text={createdTrap.token} sensitive label="Copy token" className="ui-btn-secondary px-2 py-1 text-[11px] shrink-0" />
                                          </div>
                                          <div className="flex flex-wrap items-center justify-between gap-2 rounded bg-[#141C24] px-2.5 py-1.5">
                                            <code className="font-mono text-[#A3ACB6] [overflow-wrap:anywhere]">{createdTrap.trap_url}</code>
                                            <CopyButton text={createdTrap.trap_url} sensitive label="Copy URL" className="ui-btn-secondary px-2 py-1 text-[11px] shrink-0" />
                                          </div>
                                        </div>
                                      </div>
                                    )}

                                    {trapError && <p role="alert" className="text-xs text-[#FFB4AB]">{trapError}</p>}

                                    {trapLoading ? (
                                      <p className="text-xs text-[#A3ACB6]">Loading…</p>
                                    ) : trapTokens.length === 0 ? (
                                      <p className="text-xs text-[#A3ACB6]">No leak trap tokens configured for this device.</p>
                                    ) : (
                                      <ul className="divide-y divide-[#29313A] rounded-lg border border-[#29313A] bg-[#060F16] px-3">
                                        {trapTokens.map((t) => {
                                          const isTriggered = t.triggered_at !== null;
                                          const isRevoked = t.revoked_at !== null;
                                          return (
                                            <li key={t.id} className="py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                                              <div className="min-w-0 space-y-0.5">
                                                <div className="flex flex-wrap items-center gap-2">
                                                  <span className="font-medium text-[#DAE3EE]">{t.label || "Leak trap"}</span>
                                                  <span
                                                    className={`rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-[11px] ${
                                                      isTriggered
                                                        ? "text-[#FFB4AB]"
                                                        : isRevoked
                                                        ? "text-[#A3ACB6]"
                                                        : "text-[#4BE277]"
                                                    }`}
                                                  >
                                                    {isTriggered
                                                      ? `Triggered at ${formatClock24(t.triggered_at!)}`
                                                      : isRevoked
                                                      ? "Revoked"
                                                      : "Active"}
                                                  </span>
                                                </div>
                                                <p className="text-[11px] text-[#A3ACB6] tabular-nums">
                                                  Created {formatDateIntl(toEpochMs(t.created_at), unitSystem)}
                                                  {isTriggered && t.triggered_ip ? ` · IP ${t.triggered_ip}` : ""}
                                                </p>
                                              </div>
                                              {!isRevoked && (
                                                <button
                                                  type="button"
                                                  onClick={async () => {
                                                    setTrapError("");
                                                    try {
                                                      await api(`/api/devices/${encodeURIComponent(d.id)}/decoys/${encodeURIComponent(t.id)}`, {
                                                        method: "DELETE",
                                                      });
                                                      const refreshed = await api<{ decoys: TrapTokenRow[] }>(`/api/devices/${encodeURIComponent(d.id)}/decoys`);
                                                      setTrapTokens(refreshed.decoys ?? []);
                                                    } catch (ex) {
                                                      setTrapError(ex instanceof Error ? ex.message : "Could not revoke leak trap token.");
                                                    }
                                                  }}
                                                  className="ui-btn-danger px-2.5 py-1 text-[11px] shrink-0"
                                                >
                                                  Revoke
                                                </button>
                                              )}
                                            </li>
                                          );
                                        })}
                                      </ul>
                                    )}
                                  </section>
                                </td>
                              </tr>
                              );
                            })()}
                          </Fragment>
                        );
                      })}
                  </tbody>
                </table>
              )}
            </div>

            {devices.some((d) => Boolean(d.revoked_at)) && (
              <div className="space-y-2 pt-2">
                <div className="flex items-center gap-2">
                  <h2 className="font-headline text-lg text-[#A3ACB6]">Revoked Devices</h2>
                  <span className="font-mono text-xs px-2 py-0.5 rounded-full bg-[#93000A]/40 border border-[#FFB4AB]/30 text-[#FFDAD6] tabular-nums">
                    {devices.filter((d) => Boolean(d.revoked_at)).length}
                  </span>
                </div>
                <div role="region" aria-label="Revoked devices" tabIndex={0} className="lg:glass-well lg:rounded-xl overflow-hidden lg:overflow-x-auto opacity-85">
                  <table aria-label="Revoked devices" className="block w-full lg:table text-left border-collapse">
                    <thead className="hidden lg:table-header-group bg-[#182028] border-b border-[#29313A]">
                      <tr>
                        <th className="px-4 py-2 text-xs font-medium text-[#A3ACB6]">Device Name</th>
                        <th className="px-4 py-2 text-xs font-medium text-[#A3ACB6]">Last Scopes</th>
                        <th className="px-4 py-2 text-xs font-medium text-[#A3ACB6]">IP Address</th>
                        <th className="px-4 py-2 text-xs font-medium text-[#A3ACB6]">Revoked At</th>
                        <th className="px-4 py-2 text-xs font-medium text-[#A3ACB6] text-right">Details</th>
                      </tr>
                    </thead>
                    <tbody className="block space-y-2.5 lg:space-y-0 lg:table-row-group lg:divide-y lg:divide-[#29313A]">
                      {devices
                        .filter((d) => Boolean(d.revoked_at))
                        .map((d) => {
                          const scopes = (JSON.parse(d.scopes_json) as string[]).map(sanitizeSingleLineText);
                          const safeRevokedName = sanitizeSingleLineText(d.name);
                          const isOpen = inspectDevice?.id === d.id;
                          return (
                            <Fragment key={d.id}>
                              <tr key={d.id} className="block rounded-xl glass-well p-3.5 space-y-2 lg:rounded-none lg:border-0 lg:bg-transparent lg:p-0 lg:space-y-0 lg:table-row lg:hover:bg-[#222B33]/50">
                                <td className="block lg:table-cell lg:px-4 lg:py-3 text-sm text-[#A3ACB6] font-medium">
                                  <div className="flex items-center justify-between gap-2">
                                    <div className="flex items-center gap-2.5 min-w-0">
                                      <div className="w-7 h-7 rounded-lg bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 overflow-hidden text-[#A3ACB6]">
                                        <DeviceOsIcon os={d.os} deviceName={safeRevokedName} className="w-3.5 h-3.5" />
                                      </div>
                                      <span className="truncate">{safeRevokedName}</span>
                                    </div>
                                    <button
                                      type="button"
                                      aria-label={`${isOpen ? "Hide" : "Inspect"} scopes for ${safeRevokedName}`}
                                      aria-expanded={isOpen}
                                      onClick={() => setInspectDevice(isOpen ? null : d)}
                                      className="lg:hidden min-h-[36px] px-2.5 rounded-lg bg-[#182028] border border-[#29313A] hover:bg-[#222B33] text-xs text-[#A3ACB6] whitespace-nowrap shrink-0"
                                    >
                                      {isOpen ? "Hide" : "Inspect"}
                                    </button>
                                  </div>
                                </td>
                                <td className="block lg:table-cell lg:px-4 lg:py-3 text-xs text-[#A3ACB6] truncate max-w-full lg:max-w-[200px]">
                                  {scopes.includes("*") ? "All API keys" : scopes.join(", ")}
                                </td>
                                <td className="inline-block mr-3 lg:mr-0 lg:table-cell lg:px-4 lg:py-3 font-mono text-xs text-[#A3ACB6] tabular-nums">
                                  <span className="lg:hidden text-[#A3ACB6] mr-1">IP</span>{sanitizeSingleLineText(d.last_ip)}
                                </td>
                                <td className="inline-block lg:table-cell lg:px-4 lg:py-3 text-xs text-[#FFDAD6] tabular-nums">
                                  <span className="lg:hidden text-[#A3ACB6] mr-1">Revoked</span>{d.revoked_at ? formatDateTime24(d.revoked_at * 1000, false, unitSystem) : "-"}
                                </td>
                                <td className="hidden lg:table-cell lg:px-4 lg:py-3 text-right">
                                  <button
                                    type="button"
                                    aria-label={`${isOpen ? "Hide" : "Inspect"} scopes for ${safeRevokedName}`}
                                    aria-expanded={isOpen}
                                    onClick={() => setInspectDevice(isOpen ? null : d)}
                                    className="h-7 px-2.5 rounded bg-[#182028] border border-[#29313A] hover:bg-[#222B33] text-xs text-[#A3ACB6] whitespace-nowrap shrink-0"
                                  >
                                    {isOpen ? "Hide" : "Inspect"}
                                  </button>
                                </td>
                              </tr>
                              {isOpen && (
                                <tr key={`${d.id}-revoked-scopes`} className="block lg:table-row bg-[#0B141C]/85">
                                  <td colSpan={5} className="block lg:table-cell p-3">
                                    <div className="flex flex-wrap gap-1.5 font-mono text-xs text-[#DAE3EE]">
                                      {scopes.map((sc) => (
                                        <span key={sc} className="px-2.5 py-1 rounded glass-well">
                                          {sc}
                                        </span>
                                      ))}
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </Fragment>
                          );
                        })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
          <SshHostsPanel
            refreshSignal={sshRefreshSignal}
            onCountChange={setSshHostCount}
            onEnterCode={() => {
              pairLeftRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
              window.setTimeout(() => pairLeftRef.current?.focus(), 150);
            }}
          />
          </div>
        )}

        {(securitySection === "approvals" || securitySection === "rules") && (
          <ApprovalsPanel view={securitySection} onPendingCount={setPendingApprovals} onOpenHistory={() => openAccess("audit")} onOpenRules={() => openAccess("rules")} />
        )}
        {securitySection === "audit" && (
          <div className="glass-panel rounded-xl p-4 sm:p-5 lg:p-6 flex flex-col h-[calc(100dvh-13rem)] min-h-72 tall:h-auto tall:flex-1 tall:min-h-0 space-y-3 md:space-y-3 overflow-hidden">
            <div role="region" aria-label="Audit log" className="min-h-0 flex-1 flex flex-col">
              <div className="shrink-0 mb-3 flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs text-[#A3ACB6]">Latest {audit.length} entries · maximum 200</p>
                <div className="flex flex-wrap items-center gap-2">
                  <button type="button" onClick={() => exportAuditCsv(audit)} disabled={audit.length === 0} className="rounded border border-[#29313A] bg-[#182028] px-2.5 py-1.5 text-xs text-[#DAE3EE] hover:bg-[#222B33] disabled:opacity-50">Export CSV</button>
                  <button
                    type="button"
                    title="Reload the audit log and account data"
                    onClick={() => void loadAll()}
                    className="inline-flex items-center gap-1 rounded border border-[#29313A] bg-[#182028] px-2.5 py-1.5 text-xs text-[#A3ACB6] hover:text-[#DAE3EE]"
                  >
                    <RefreshCw className="w-3.5 h-3.5" /> Refresh
                  </button>
                </div>
              </div>
              {/* Mobile 1-row expandable list (< md) with internal scroll */}
              <div className="md:hidden min-h-0 flex-1 flex flex-col gap-2.5 tabular-nums text-xs">
                {mobileAudit.length === 0 ? (
                  <p className="py-8 text-center text-[#A3ACB6]">No activity yet.</p>
                ) : (
                  <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain rounded-xl glass-well divide-y divide-[#29313A]">
                    {mobileAudit.map((a, idx) => {
                      const svc = catalogueMap.get(a.service);
                      const safeService = sanitizeSingleLineText(a.service);
                      const safeMethod = sanitizeSingleLineText(a.method);
                      const safePath = sanitizeSingleLineText(a.path);
                      const safeScope = sanitizeSingleLineText(a.scope);
                      const ok = a.status >= 200 && a.status < 400;
                      const isOpen = expandedAuditId === a.id;
                      const dateLabel = formatDateIntl(a.ts, unitSystem);
                      const prevDateLabel = idx > 0 ? formatDateIntl(mobileAudit[idx - 1]!.ts, unitSystem) : null;
                      const showDateHeader = idx === 0 || dateLabel !== prevDateLabel;
                      return (
                        <Fragment key={a.id}>
                          {showDateHeader && (
                            <div className="sticky top-0 z-10 flex items-center gap-2 bg-[#141C24]/95 backdrop-blur px-3 py-2 text-xs font-mono font-semibold text-[#DAE3EE] border-b border-[#29313A]">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#4BE277] shrink-0" />
                              <span>{dateLabel}</span>
                            </div>
                          )}
                          <div>
                            <button
                              type="button"
                              aria-expanded={isOpen}
                              onClick={() => setExpandedAuditId(isOpen ? null : a.id)}
                              className="w-full px-3 py-2.5 flex items-center gap-2.5 text-left hover:bg-[#141C24]/80 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#4BE277] transition"
                            >
                              <div className="w-6 h-6 rounded bg-[#182028] border border-[#29313A] flex items-center justify-center shrink-0 overflow-hidden text-[#4BE277]">
                                {a.service === "nooops" ? (
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                ) : (
                                  <ServiceBrandIcon serviceId={a.service} brandId={svc?.brand_id} brandName={svc?.name} customIcon={svc?.icon_data_url} className="h-full w-full" />
                                )}
                              </div>
                              <span className="font-mono text-[#DAE3EE] truncate flex-1">{safeMethod} {safePath}</span>
                              <span className="font-mono text-[11px] text-[#A3ACB6] shrink-0">
                                {formatAuditTime(a.ts, unitSystem).replace(/:\d{2}(?=\s|$)/, "")}
                              </span>
                              <span className={`font-mono text-[11px] font-medium shrink-0 ${ok ? "text-[#4BE277]" : "text-[#FFB4AB]"}`}>
                                {a.status}
                              </span>
                              <ChevronDown className={`w-3.5 h-3.5 text-[#A3ACB6] shrink-0 transition-transform ${isOpen ? "rotate-180" : ""}`} />
                            </button>
                            {isOpen && (
                              <div className="border-t border-[#29313A]/60 bg-[#0B141C]/80 px-3 py-2.5 space-y-1 text-[11px]">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-[#DAE3EE]">{sanitizeSingleLineText(svc?.name ?? safeService)}</span>
                                  <span className="font-mono text-[#A3ACB6]">{formatDateTime24(a.ts, true, unitSystem)}</span>
                                </div>
                                <div className="flex items-center justify-between gap-2 text-[#A3ACB6]">
                                  <span className="font-mono truncate">Scope: {safeScope}</span>
                                  <span className="shrink-0" title={sanitizeSingleLineText(a.outcome)}>{outcomeLabel(a.outcome)}</span>
                                </div>
                              </div>
                            )}
                          </div>
                        </Fragment>
                      );
                    })}
                  </div>
                )}
                {mobileAuditLimit < audit.length && (
                  <button
                    type="button"
                    onClick={() => setMobileAuditLimit((n) => n + 25)}
                    className="ui-btn-secondary w-full py-2.5 text-xs"
                  >
                    Show more ({audit.length - mobileAuditLimit} remaining)
                  </button>
                )}
              </div>
              {/* Desktop/tablet table (md+) with sticky date headers, status pills & internal scroll */}
              <div className="hidden md:block min-h-0 flex-1 overflow-y-auto overflow-x-auto overscroll-contain rounded-xl glass-well">
              <table aria-label="Audit log" className="w-full table-fixed text-xs text-left border-collapse">
                <colgroup>
                  <col style={{ width: "12%" }} /><col style={{ width: "13%" }} /><col style={{ width: "16%" }} />
                  <col style={{ width: "12%" }} /><col style={{ width: "26%" }} /><col style={{ width: "8%" }} /><col style={{ width: "13%" }} />
                </colgroup>
                <thead className="sticky top-0 z-20 bg-[#141C24] text-[#A3ACB6] border-b border-[#29313A]">
                  <tr>
                    <th className="truncate py-2.5 pl-3 pr-2">Time</th>
                    <th className="truncate py-2.5 pr-2">Actor</th>
                    <th className="truncate py-2.5 pr-2">Scope</th>
                    <th className="truncate py-2.5 pr-2">Service</th>
                    <th className="truncate py-2.5 pr-2">Request</th>
                    <th className="truncate py-2.5 pr-2">Status</th>
                    <th className="truncate py-2.5 pr-3">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#29313A]/60 tabular-nums">
                  {visibleAudit.map((a, idx) => {
                    const ok = a.status >= 200 && a.status < 400;
                    const isOpen = expandedAuditId === a.id;
                    const safeActorId = sanitizeSingleLineText(a.actor_id);
                    const safeScope = sanitizeSingleLineText(a.scope);
                    const safeService = sanitizeSingleLineText(a.service);
                    const safeMethod = sanitizeSingleLineText(a.method);
                    const safePath = sanitizeSingleLineText(a.path);
                    const dateLabel = formatDateIntl(a.ts, unitSystem);
                    const prevDateLabel = idx > 0 ? formatDateIntl(visibleAudit[idx - 1]!.ts, unitSystem) : null;
                    const showDateHeader = idx === 0 || dateLabel !== prevDateLabel;
                    return (
                      <Fragment key={a.id}>
                        {showDateHeader && (
                          <tr className="bg-[#141C24]/95">
                            <td colSpan={7} className="px-3 py-1.5 font-mono text-[11px] font-semibold text-[#DAE3EE] border-b border-[#29313A]">
                              <span className="inline-flex items-center gap-2">
                                <span className="w-1.5 h-1.5 rounded-full bg-[#4BE277]" />
                                <span>{dateLabel}</span>
                              </span>
                            </td>
                          </tr>
                        )}
                        <tr
                          onClick={() => setExpandedAuditId(isOpen ? null : a.id)}
                          className="whitespace-nowrap cursor-pointer hover:bg-[#141C24]/70 transition"
                        >
                          <td title={formatDateTime24(a.ts, true, unitSystem)} className="overflow-hidden text-ellipsis py-2 pl-3 pr-2 text-[#A3ACB6] font-mono">
                            <button
                              type="button"
                              aria-expanded={isOpen}
                              aria-label={`${formatAuditTime(a.ts, unitSystem)}, details of ${safeService} ${safeMethod} ${safePath}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                setExpandedAuditId(isOpen ? null : a.id);
                              }}
                              className="inline-flex items-center gap-1 font-mono text-left text-[#A3ACB6] hover:text-[#DAE3EE]"
                            >
                              {isOpen ? <ChevronDown className="h-3 w-3 shrink-0" /> : <ChevronRight className="h-3 w-3 shrink-0" />}
                              {formatAuditTime(a.ts, unitSystem)}
                            </button>
                          </td>
                          <td title={safeActorId} className="overflow-hidden text-ellipsis py-2 pr-2 font-mono">{safeActorId.slice(0, 12)}</td>
                          <td title={safeScope} className="overflow-hidden text-ellipsis py-2 pr-2">{safeScope}</td>
                          <td title={safeService} className="overflow-hidden text-ellipsis py-2 pr-2 font-medium text-[#DAE3EE]">{safeService}</td>
                          <td title={`${safeMethod} ${safePath}`} className="overflow-hidden text-ellipsis py-2 pr-2 font-mono">
                            {safeMethod} {safePath}
                          </td>
                          <td className="py-2 pr-2 font-mono">
                            <span className={`inline-block text-[11px] px-2 py-0.5 rounded-full border ${
                              ok
                                ? "bg-[#4BE277]/10 border-[#4BE277]/35 text-[#4BE277]"
                                : "bg-[#93000A]/25 border-[#FFB4AB]/35 text-[#FFB4AB]"
                            }`}>
                              {a.status}
                            </span>
                          </td>
                          <td title={sanitizeSingleLineText(a.outcome)} className="overflow-hidden text-ellipsis py-2 pr-3">
                            <span className="block max-w-full truncate text-[#A3ACB6]">
                              {outcomeLabel(a.outcome)}
                            </span>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-[#0B141C]/90">
                            <td colSpan={7} className="px-3 py-2.5 text-xs border-t border-[#29313A]/60">
                              <div className="flex flex-wrap items-center justify-between gap-3">
                                <span className="font-mono text-[#DAE3EE] break-all">{safeMethod} {safePath}</span>
                                <span className="font-mono text-[11px] text-[#A3ACB6]">
                                  Actor: {safeActorId} · {formatDateTime24(a.ts, true, unitSystem)}
                                </span>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
              </div>
              <div className="hidden md:flex shrink-0 items-center justify-between gap-3 border-t border-[#29313A] pt-2.5 text-xs text-[#A3ACB6] tabular-nums">
                <span>
                  {audit.length === 0 ? "No entries" : `Showing ${(currentAuditPage - 1) * auditPageSize + 1}–${Math.min(currentAuditPage * auditPageSize, audit.length)} of ${audit.length}`}
                </span>
                <div className="flex items-center gap-3">
                  <div {...auditRowsMenu.containerProps} className="relative flex items-center gap-2">
                    <span>Rows</span>
                    <button type="button" ref={auditRowsMenu.trigger} aria-haspopup="listbox" aria-expanded={auditRowsMenu.open} aria-controls="audit-page-size-options" onClick={() => auditRowsMenu.setOpen((open) => !open)} className="ui-btn-secondary inline-flex min-w-16 items-center justify-between gap-2 px-2.5 py-1 text-xs text-[#DAE3EE]">
                      {auditPageSize}<ChevronDown className={`h-3.5 w-3.5 text-[#A3ACB6] transition-transform ${auditRowsMenu.open ? "rotate-180" : ""}`} />
                    </button>
                    {auditRowsMenu.open && (
                      <div id="audit-page-size-options" role="listbox" aria-label="Audit entries per page" className="absolute bottom-full right-0 z-40 mb-2 w-32 rounded-lg border border-[#5A626C] bg-[#141C24] p-1.5 shadow-[0_12px_28px_rgba(0,0,0,0.45)]">
                        {[25, 50, 150, 200].map((size) => (
                          <button key={size} type="button" role="option" aria-selected={auditPageSize === size} onClick={() => { setAuditPageSize(size as 25 | 50 | 150 | 200); setAuditPage(1); auditRowsMenu.dismiss(); }} className={`flex h-8 w-full items-center justify-between rounded-md px-2.5 text-left text-xs ${auditPageSize === size ? "bg-[#4BE277]/15 font-medium text-[#4BE277]" : "text-[#DAE3EE] hover:bg-[#222B33]"}`}>
                            <span>{size} rows</span>{auditPageSize === size && <Check className="h-3.5 w-3.5" />}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button type="button" disabled={currentAuditPage <= 1} onClick={() => setAuditPage(Math.max(1, currentAuditPage - 1))} className="ui-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-xs disabled:opacity-40">
                      <ArrowLeft className="h-3.5 w-3.5" />Prev
                    </button>
                    <span className="px-1.5 font-mono text-[11px] text-[#DAE3EE]">{currentAuditPage} / {auditPageCount}</span>
                    <button type="button" disabled={currentAuditPage >= auditPageCount} onClick={() => setAuditPage(Math.min(auditPageCount, currentAuditPage + 1))} className="ui-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-xs disabled:opacity-40">
                      Next<ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              </div>
              </div>
          </div>
        )}
            </div>
          </section>
          </div>
        )}
      </main>

      {!isDesktop && revealTarget && (() => {
        const svc = catalogueMap.get(revealTarget.service);
        const serviceName = revealTarget.service === "cloudflare-rw" || svc?.name === "Cloudflare (Read/Write)"
          ? "Cloudflare"
          : svc?.name ?? revealTarget.service;
        return (
          <Modal label={`Reveal ${serviceName} key`} close={closeRevealModal}>
            <div className="w-full max-w-md rounded-xl glass-panel p-5">
              {renderRevealBody(serviceName)}
            </div>
          </Modal>
        );
      })()}

      {pendingDragDrop && (
        <Modal
          label="Confirm scope change"
          close={() => {
            if (!updatingDraggedSecretId) {
              setPendingDragDrop(null);
              setDragTotpCode("");
              setDragTotpErr(null);
            }
          }}
        >
          <form onSubmit={confirmPendingDragDrop} className="w-full max-w-sm rounded-xl glass-panel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-semibold text-base text-[#DAE3EE]">Confirm Scope Change</h2>
              <button
                type="button"
                disabled={Boolean(updatingDraggedSecretId)}
                onClick={() => {
                  setPendingDragDrop(null);
                  setDragTotpCode("");
                  setDragTotpErr(null);
                }}
                className="text-xs text-[#A3ACB6] hover:text-[#DAE3EE] disabled:opacity-40"
              >
                Close
              </button>
            </div>
            <p className="text-xs text-[#A3ACB6] leading-relaxed">
              {pendingDragDrop.description}. Enter a fresh 6-digit authenticator code to widen or reassign access.
            </p>
            {dragTotpErr && <div role="alert" className="text-xs text-[#FFB4AB]">{dragTotpErr}</div>}
            <input
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              maxLength={6}
              aria-label="6-digit authenticator code"
              placeholder="000 000"
              value={dragTotpCode}
              onChange={(e) => setDragTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              className="ui-code-input w-full"
              required
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={Boolean(updatingDraggedSecretId)}
                onClick={() => {
                  setPendingDragDrop(null);
                  setDragTotpCode("");
                  setDragTotpErr(null);
                }}
                className="ui-btn-secondary px-3 py-2 text-xs disabled:opacity-40"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={Boolean(updatingDraggedSecretId) || dragTotpCode.length !== 6}
                className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50"
              >
                {updatingDraggedSecretId ? "Saving..." : "Confirm"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {ghSyncOpen && (
        <Modal label="Sync GitHub organizations and repositories" close={() => { setGhSyncOpen(false); setGhSyncTotp(""); }}>
          <div className="flex max-h-[calc(100dvh-2rem)] w-full max-w-md flex-col rounded-xl glass-panel">
            <div className="flex shrink-0 items-center justify-between px-5 pb-3 pt-5">
              <h2 className="font-semibold text-base text-[#DAE3EE]">Sync GitHub Orgs &amp; Repos</h2>
              <button
                type="button"
                onClick={() => { setGhSyncOpen(false); setGhSyncTotp(""); }}
                className="text-xs text-[#A3ACB6] hover:text-[#DAE3EE]"
              >
                Close
              </button>
            </div>
            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto pl-5 pr-3 [scrollbar-gutter:stable] pb-5 pt-1">
            {err && <div role="alert" className="text-sm text-[#FFB4AB]">{err}</div>}
            {(
              <div className="space-y-3">
                {ghStatus.oauth_configured && (
                  <div className="space-y-2">
                    <p className="text-xs text-[#A3ACB6] leading-relaxed">
                      {typeof ghStatus.install_url === "string" && ghStatus.install_url.startsWith("https://") && (
                        <a className="underline text-[#4BE277]" href={ghStatus.install_url} target="_blank" rel="noopener noreferrer">Install the GitHub App</a>
                      )}
                      {" "}Select repositories during installation, then connect your account. Reconnect when the user token expires.
                    </p>
                    <button
                      type="button"
                      onClick={() => void handleStartGitHubOAuth()}
                      className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#22C55E] hover:bg-[#4BE277] text-[#002B10] px-4 py-2.5 text-xs font-semibold transition"
                    >
                      Connect GitHub →
                    </button>
                  </div>
                )}

                <div className={ghStatus.oauth_configured ? "border-t border-[#29313A] pt-3 space-y-2.5" : "space-y-3"}>
                  <p className="text-xs text-[#A3ACB6] leading-relaxed">
                    {ghStatus.oauth_configured ? "Or use a fine-grained token with read-only metadata access for selected repositories." : (
                      <>
                        Use a fine-grained token with read-only metadata access for selected repositories.{" "}
                        <a
                          href="https://github.com/settings/personal-access-tokens/new"
                          target="_blank"
                          rel="noreferrer"
                          className="text-[#4BE277] hover:underline"
                        >
                          Generate token →
                        </a>
                      </>
                    )}
                  </p>
                  <form onSubmit={handleSyncGitHub} className="space-y-3">
                    <div>
                      <input
                        type="password"
                        aria-label="GitHub personal access token"
                        autoComplete="off"
                        value={ghToken}
                        onChange={(e) => setGhToken(e.target.value)}
                        placeholder="ghp_... or github_pat_..."
                        className="w-full rounded-lg border border-[#29313A] bg-[#060F16] px-3 py-2 text-sm font-mono focus:border-[#4BE277]"
                        required
                      />
                    </div>
                    <div className="flex flex-wrap items-end justify-between gap-2 border-t border-[#29313A] pt-3">
                      <label className="block text-xs text-[#A3ACB6]">6-digit authenticator code
                        <input
                          autoComplete="one-time-code"
                          inputMode="numeric"
                          value={ghSyncTotp}
                          onChange={(e) => setGhSyncTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                          placeholder="000 000"
                          className="ui-code-input mt-1 block w-36 py-1.5 text-xs"
                          required
                        />
                      </label>
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => { setGhSyncOpen(false); setGhSyncTotp(""); }}
                          className="ui-btn-secondary px-3 py-2 text-xs"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          disabled={ghSyncing || !ghToken.trim() || ghSyncTotp.length !== 6}
                          className="ui-btn-primary px-4 py-2 text-xs font-semibold disabled:opacity-50"
                        >
                          {ghSyncing ? "Syncing..." : "Pull with Token"}
                        </button>
                      </div>
                    </div>
                  </form>
                </div>
              </div>
            )}
            </div>
          </div>
        </Modal>
      )}

      {/* Status bar (md and up). Phones have the same details in Settings > Personal. */}
      <footer className="relative z-30 hidden h-7 shrink-0 items-center justify-between gap-4 border-t border-[#29313A] bg-[#141C24] px-4 text-[11px] text-[#A3ACB6] md:flex lg:px-6">
        <span>NoOops Community Edition</span>
        <span className="flex items-center gap-4">
          <a href={LICENSE_URL} target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">AGPL-3.0 license<span className="sr-only"> (opens in a new tab)</span></a>
          <a href={SOURCE_URL} target="_blank" rel="noopener noreferrer" className="hover:text-[#DAE3EE] hover:underline">Source code<span className="sr-only"> (opens in a new tab)</span></a>
        </span>
      </footer>

      {/* Mobile Bottom Tab Bar (< md) */}
      <nav aria-label="Primary navigation" className="md:hidden fixed bottom-0 inset-x-0 z-30 border-t border-[#29313A] bg-[#141C24]/95 backdrop-blur-xl px-2 pt-1.5 pb-[max(0.4rem,env(safe-area-inset-bottom))] grid grid-cols-3 gap-1">
        {(
          [
            ["vault", "Vault", KeyRound],
            ["security", "Access", ShieldCheck],
            ["settings", "Settings", SlidersHorizontal],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            aria-current={tab === id ? "page" : undefined}
            key={id}
            type="button"
            onClick={() => {
              setMobileScopeOpen(false);
              navigateDashboard(id);
            }}
            className={`flex flex-col items-center justify-center gap-0.5 min-h-[46px] rounded-lg px-2 py-1 text-[11px] font-medium transition ${
              tab === id
                ? "bg-[#222B33] text-[#DAE3EE]"
                : "text-[#A3ACB6] hover:text-[#DAE3EE]"
            }`}
          >
            <Icon className={`w-5 h-5 ${tab === id ? "text-[#4BE277]" : ""}`} />
            <span>{label}</span>
          </button>
        ))}
      </nav>
      {guideOpen && (() => {
        const orgSlug = orgs.find((o) => o.id === selectedOrgId)?.slug ?? null;
        const repoObj = repos.find((r) => r.id === selectedRepoId);
        const repoOrgSlug = repoObj ? orgs.find((o) => o.id === repoObj.org_id)?.slug ?? orgSlug : orgSlug;
        const envObj = envs.find((e) => e.id === selectedEnvId);
        const activeScope = repoObj && repoOrgSlug
          ? envObj ? `${repoOrgSlug}/${repoObj.name}/${envObj.name}` : `${repoOrgSlug}/${repoObj.name}`
          : null;
        const cappedCount = devices.filter((d) => !d.revoked_at && d.max_calls !== null).length;
        return (
          <WorkspaceGuidePanel
            ctx={{
              origin: typeof window !== "undefined" ? window.location.origin : "https://nooops.dev",
              username: status.username ?? "",
              activeTab: tab,
              securitySection,
              settingsSection,
              activeScope,
              secretsInScope: visibleSecrets.length,
              activeDeviceCount,
              cappedDeviceCount: cappedCount,
              pendingDeviceCount: pendingApprovals + (pendingReq ? 1 : 0),
            }}
            onClose={() => setGuideOpen(false)}
          />
        );
      })()}
    </div>
  );
}
