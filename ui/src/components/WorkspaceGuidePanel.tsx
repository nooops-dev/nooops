import type { AccessSection, SettingsSection } from "./SettingsLayout.js";
import { useEffect, useRef, useState } from "react";
import { CopyButton } from "./CopyButton.js";
import { BookOpen, ChevronDown, ExternalLink, FolderGit2, KeyRound, ShieldCheck, SlidersHorizontal, Terminal, X } from "./icons.js";

export type GuideTabId = "vault" | "cli" | "security" | "init" | "settings";

export interface WorkspaceGuideContext {
  origin: string;
  username: string;
  activeTab: "vault" | "security" | "settings";
  securitySection: AccessSection;
  settingsSection: SettingsSection;
  activeScope: string | null;
  secretsInScope: number;
  activeDeviceCount: number;
  cappedDeviceCount: number;
  pendingDeviceCount: number;
}

const ACCESS_LABELS: Record<AccessSection, string> = { devices: "Devices and servers", approvals: "Approvals", rules: "Approval rules", audit: "Activity" };
const SETTINGS_LABELS: Record<WorkspaceGuideContext["settingsSection"], string> = {
  personal: "Account and sign-in",
  preferences: "Preferences",
  accounts: "New accounts",
  services: "Custom services",
  github: "GitHub",
  backups: "Backups",
  danger: "Delete data",
};

function CopySnippet({ label, code }: { label: string; code: string }) {
  return (
    <div className="rounded-lg border border-[#29313A] bg-[#0B141C] p-3">
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] uppercase tracking-wider text-[#A3ACB6]">{label}</span>
        <CopyButton
          text={code}
          ariaLabel={`Copy ${label}`}
          className="ui-btn-secondary inline-flex items-center gap-1 px-2 py-0.5 text-[11px]"
        />
      </div>
      <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-[#DAE3EE]">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function defaultGuideSection(ctx: WorkspaceGuideContext): GuideTabId {
  if (ctx.activeTab === "security") return "security";
  if (ctx.activeTab === "settings") return "settings";
  return "vault";
}

export function WorkspaceGuidePanel({
  ctx,
  onClose,
}: {
  ctx: WorkspaceGuideContext;
  onClose: () => void;
}) {
  const [section, setSection] = useState<GuideTabId>(() => defaultGuideSection(ctx));
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setSection(defaultGuideSection(ctx));
  }, [ctx.activeTab, ctx.securitySection, ctx.settingsSection]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (menuOpen) setMenuOpen(false);
        else onClose();
      }
    };
    const onDown = (e: MouseEvent) => {
      if (menuOpen && menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [menuOpen, onClose]);

  const scope = ctx.activeScope || "owner/repo";
  const screenLabel =
    ctx.activeTab === "vault"
      ? "Vault"
      : ctx.activeTab === "security"
        ? `Access (${ACCESS_LABELS[ctx.securitySection]})`
        : `Settings (${SETTINGS_LABELS[ctx.settingsSection]})`;

  const tabs: Array<[GuideTabId, string, string, typeof KeyRound]> = [
    ["vault", "Vault & Scopes", "Keys, drag & hide", KeyRound],
    ["cli", "CLI, SDKs & MCP", "nooops env, Keychain", Terminal],
    ["security", "Devices, Hosts & Approvals", "SSH Knock & caps", ShieldCheck],
    ["init", "Repo Scan & Git Guard", "nooops init", FolderGit2],
    ["settings", "Settings & Backups", "Services & .nps", SlidersHorizontal],
  ];
  const currentTab = tabs.find(([id]) => id === section) ?? tabs[0]!;
  const CurrentIcon = currentTab[3];
  const urlFlag = ctx.origin !== "https://app.nooops.dev" ? ` --url ${ctx.origin}` : "";

  return (
    <aside
      aria-label="Workspace Guide"
      className="animate-drawer-right fixed top-[53px] md:top-[59px] bottom-[62px] md:bottom-7 right-0 z-40 w-full sm:w-[380px] lg:w-[400px] p-2 sm:p-3 md:p-0 pointer-events-none flex flex-col"
    >
      <div className="glass-panel pointer-events-auto flex h-full w-full flex-col overflow-hidden rounded-xl md:rounded-none border border-[#29313A] md:border-y-0 md:border-r-0 shadow-2xl">
        <div className="flex items-center justify-between gap-3 border-b border-[#29313A] bg-[#0B141C]/85 px-4 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <BookOpen className="h-4 w-4 text-[#4BE277] shrink-0" />
              <h2 className="font-headline text-base text-[#DAE3EE] truncate">
                Workspace Guide
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-[#A3ACB6] truncate">
              <span className="text-[#DAE3EE] font-medium">{screenLabel}</span> ·{" "}
              <code className="font-mono text-[#4BE277]">{scope}</code>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close guide"
            title="Close guide"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#29313A] bg-[#182028] text-[#A3ACB6] hover:text-[#DAE3EE]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2 border-b border-[#29313A] bg-[#0B141C]/50 px-4 py-2.5 text-xs">
          <div className="rounded-md border border-[#29313A]/80 bg-[#141C24]/80 px-2.5 py-1.5">
            <div className="text-xs uppercase tracking-wider text-[#A3ACB6]">Active scope</div>
            <div className="mt-0.5 truncate font-mono text-[#4BE277]">{ctx.activeScope ?? "None selected"}</div>
          </div>
          <div className="rounded-md border border-[#29313A]/80 bg-[#141C24]/80 px-2.5 py-1.5">
            <div className="text-xs uppercase tracking-wider text-[#A3ACB6]">Secrets here</div>
            <div className="mt-0.5 font-mono text-[#DAE3EE]">{ctx.secretsInScope} visible</div>
          </div>
          <div className="rounded-md border border-[#29313A]/80 bg-[#141C24]/80 px-2.5 py-1.5">
            <div className="text-xs uppercase tracking-wider text-[#A3ACB6]">Paired devices</div>
            <div className="mt-0.5 font-mono text-[#DAE3EE]">
              {ctx.activeDeviceCount} active ({ctx.cappedDeviceCount} capped)
            </div>
          </div>
          <div className="rounded-md border border-[#29313A]/80 bg-[#141C24]/80 px-2.5 py-1.5">
            <div className="text-xs uppercase tracking-wider text-[#A3ACB6]">Pending approvals</div>
            <div className="mt-0.5 font-mono text-[#DAE3EE]">{ctx.pendingDeviceCount} waiting</div>
          </div>
        </div>

        <div ref={menuRef} style={{ zIndex: 40 }} className="relative z-40 border-b border-[#29313A] bg-[#0B141C]/40 px-4 py-2.5">
          <button
            type="button"
            aria-haspopup="listbox"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((o) => !o)}
            className={`flex w-full items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition ${
              menuOpen
                ? "border-[#4BE277]/50 bg-[#182028] text-[#DAE3EE]"
                : "border-[#29313A] bg-[#182028] text-[#DAE3EE] hover:border-[#5A626C]"
            }`}
          >
            <span className="flex min-w-0 items-center gap-2">
              <CurrentIcon className="h-4 w-4 shrink-0 text-[#4BE277]" />
              <span className="truncate">{currentTab[1]}</span>
              <span className="hidden sm:inline truncate text-xs font-normal text-[#A3ACB6]">
                · {currentTab[2]}
              </span>
            </span>
            <ChevronDown className={`h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform ${menuOpen ? "rotate-180" : ""}`} />
          </button>

          {menuOpen && (
            <div
              role="listbox"
              aria-label="Guide topics"
              className="animate-row absolute left-4 right-4 top-full z-50 mt-1 rounded-lg border border-[#5A626C] bg-[#141C24] p-1.5 shadow-2xl space-y-0.5"
            >
              {tabs.map(([id, label, hint, Icon]) => {
                const active = section === id;
                return (
                  <button
                    key={id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => {
                      setSection(id);
                      setMenuOpen(false);
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition ${
                      active
                        ? "border border-[#29313A] bg-[#222B33] font-medium text-[#DAE3EE]"
                        : "border border-transparent text-[#A3ACB6] hover:bg-[#182028] hover:text-[#DAE3EE]"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <Icon className={`h-4 w-4 shrink-0 ${active ? "text-[#4BE277]" : ""}`} />
                      <span className={active ? "text-[#4BE277]" : ""}>{label}</span>
                    </span>
                    <span className="shrink-0 text-xs text-[#A3ACB6]">{hint}</span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div key={section} className="animate-view flex-1 overflow-y-auto overflow-x-hidden p-4 space-y-4 text-sm text-[#B5C1CF] leading-relaxed">
          {section === "vault" && (
            <>
              <div className="space-y-1.5">
                <h3 className="font-headline text-base text-[#DAE3EE]">How Vault &amp; Scopes work</h3>
                <p>
                  NoOops encrypts stored API keys. When your agent sends a request through NoOops, it uses a device token. NoOops adds the API key before forwarding the request.
                </p>
              </div>
              <ol className="list-decimal space-y-2 pl-5 marker:text-[#4BE277]">
                <li>
                  <strong className="text-[#DAE3EE]">Pick a scope on the left:</strong>{" "}
                  Choose an Account, Repository, or Environment (currently{" "}
                  <code className="font-mono text-[#4BE277]">{scope}</code>). NoOops looks for a matching key at the environment level first, then the repository, then the account.
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Add &amp; drag:</strong>{" "}
                  Click <strong className="text-[#DAE3EE]">Add</strong>, pick a service, and paste the key once. Notes and files go in the same way, and your AI tools never see them. On desktop, drag a key onto any repo or org to assign or remove it (2FA grace window is configurable under <strong>Settings → Account and sign-in</strong>).
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Hidden &amp; removed repos:</strong>{" "}
                  Hide noisy repos (or toggle <em>Hide .github</em>) from the Scope Tree without revoking keys. If a repo is deleted on GitHub while holding keys, NoOops alerts you via the Notifications bell so you can move its keys safely.
                </li>
              </ol>
              <CopySnippet
                label={`Test ${scope} from CLI`}
                code={`nooops use ${scope}\nnooops call openai POST /v1/responses --data '{"model":"gpt-4o-mini","input":"hi"}'`}
              />
            </>
          )}

          {section === "cli" && (
            <>
              <div className="space-y-1.5">
                <h3 className="font-headline text-base text-[#DAE3EE]">Use normal SDKs &amp; AI agents</h3>
                <p>
                  Run <code>nooops</code> by itself for an interactive arrow-key menu grouped by task, or <code>nooops help &lt;topic&gt;</code> for focused command help. The CLI binds credentials to your trusted server URL and stores them in Linux <code>nooopsd</code> (keeping the permanent token isolated from your apps), OS Keychain / Windows DPAPI, or passphrase-encrypted <code>token.enc</code> when unavailable (use <code>--keychain-only</code> to forbid file fallback, or <code>NOOOPS_DEVICE_TOKEN</code> for containers). Older installs can run <code>nooops migrate</code> without re-pairing.
                </p>
              </div>
              <CopySnippet
                label="1. Pair device & check token storage"
                code={`nooops connect${urlFlag}\nnooops status`}
              />
              <p className="text-xs text-warn">
                Check token storage first. CLI v0.1.18 can export the full device token without asking when the session is outside nooopsd.
              </p>
              <CopySnippet
                label={`2. Route SDKs through ${scope}`}
                code={`# Bash with nooopsd\nexports="$(nooops env --scope ${scope})" && eval "$exports" && unset exports`}
              />
              <p className="text-xs text-[#A3ACB6]">
                <strong className="text-[#DAE3EE]">Protect your token:</strong>{" "}
                With a daemon session, <code>nooops env</code> exports a short-lived local token for one scope. In builds with export protection, other sessions require <code>--allow-device-token</code>. That flag exposes every device grant to programs inheriting the token, even with <code>--scope</code>. Prefer <code>nooops call</code> or MCP in shared environments. The SDK exports point <code>OPENAI_BASE_URL</code>, <code>ANTHROPIC_BASE_URL</code>, <code>DEEPSEEK_BASE_URL</code>, <code>RESEND_BASE_URL</code>, and <code>ELEVENLABS_BASE_URL</code> at NoOops.
              </p>
              <CopySnippet
                label="3. Wire up MCP agents"
                code={`nooops setup\n# Exposes: nooops_status, nooops_use, nooops_call`}
              />
            </>
          )}

          {section === "security" && (
            <>
              <div className="space-y-1.5">
                <h3 className="font-headline text-base text-[#DAE3EE]">Devices, SSH Hosts &amp; Approvals</h3>
                <p>
                  Manage paired API devices and SSH servers together under <strong>Access → Devices and servers</strong> using one auto-detecting approval box. Risky outbound requests are held under <strong>Approvals</strong> until you confirm with 2FA or a phone passkey.
                </p>
              </div>
              <ul className="list-disc space-y-2 pl-5 marker:text-[#4BE277]">
                <li>
                  <strong className="text-[#DAE3EE]">SSH Knock:</strong>{" "}
                  Register a Linux or Windows server with <code>nooops ssh host</code>, then grant laptops SSH access with <code>nooops ssh knock</code>. Lock any host or revoke any key in 1 tap.
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Call caps &amp; presets:</strong>{" "}
                  Enforce <strong>Read-only</strong> or <strong>Developer</strong> presets, restrict services, and set daily or total call caps per device under <strong>Manage</strong>.
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Trust &amp; echo boundaries:</strong>{" "}
                  Agents have no key-reveal command or MCP tool, and the proxy strips credential headers and blocks echoed keys - never paste revealed keys or <code>.nps</code> backups into an agent chat.
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Revoke anytime:</strong>{" "}
                  Use <strong>Revoke</strong> or <strong>Panic: Revoke All Devices</strong> to block new requests, and review alerts in the Notifications bell or Activity.
                </li>
              </ul>
            </>
          )}

          {section === "init" && (
            <>
              <div className="space-y-1.5">
                <h3 className="font-headline text-base text-[#DAE3EE]">Check for keys before committing</h3>
                <p>
                  Run <code>nooops init</code> in a Git repository to scan for common API key formats and install a check that runs before commits.
                </p>
              </div>
              <CopySnippet
                label="Scan & install pre-commit hook"
                code={`cd your-project\nnooops init`}
              />
              <ul className="list-disc space-y-2 pl-5 marker:text-[#4BE277]">
                <li>
                  <strong className="text-[#DAE3EE]">Scan results:</strong>{" "}
                  Matches show the file, line number and a masked preview (<code>sk-pro…ABCD</code>).
                </li>
                <li>
                  <strong className="text-[#DAE3EE]">Git check:</strong>{" "}
                  The check blocks commits when it recognizes a key pattern. It can miss secrets, so review your changes before committing.
                </li>
              </ul>
            </>
          )}

          {section === "settings" && (
            <>
              <div className="space-y-1.5">
                <h3 className="font-headline text-base text-[#DAE3EE]">Preferences, Services, GitHub &amp; .nps backups</h3>
                <p>
                  Switch International/US date order under <strong>Preferences</strong>, manage private HTTPS endpoints under <strong>Custom services</strong>, choose included repos under <strong>GitHub</strong>, or export/restore encrypted <code>.nps</code> backups under <strong>Backups</strong>.
                </p>
              </div>
              <CopySnippet
                label="Decrypt a .nps backup offline"
                code={`nooops recover vault-backup.nps`}
              />
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#29313A] bg-[#0B141C]/85 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <a href="https://nooops.dev/docs" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[#4BE277] hover:underline">
              Full Docs <ExternalLink className="h-3 w-3" />
            </a>
            <a href="https://nooops.dev/docs/quickstart" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[#A3ACB6] hover:text-[#DAE3EE]">
              Quickstart <ExternalLink className="h-3 w-3" />
            </a>
            <a href="https://nooops.dev/docs/access" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[#A3ACB6] hover:text-[#DAE3EE]">
              Access <ExternalLink className="h-3 w-3" />
            </a>
          </div>
          <button type="button" onClick={onClose} className="ui-btn-secondary px-2.5 py-1 text-xs">
            Close
          </button>
        </div>
      </div>
    </aside>
  );
}
