import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { sanitizeSingleLineText, type SshHost, type SshKeyGrant } from "@nooops/shared";
import { api } from "../api.js";
import { CopyButton } from "./CopyButton.js";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Laptop,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Terminal,
  Trash2,
  X,
} from "./icons.js";

function format24h(epochSec: number | null): string {
  if (!epochSec) return "Never";
  const d = new Date(epochSec * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function syncStatusBadge(lastSyncedAt: number | null, nowSec: number): { label: string; cls: string } {
  if (!lastSyncedAt) {
    return {
      label: "Waiting for first sync",
      cls: "bg-[#222B33] border border-[#FFB95F]/40 text-[#FFB95F]",
    };
  }
  const ageSec = Math.max(0, nowSec - lastSyncedAt);
  if (ageSec <= 120) {
    return {
      label: `Synced ${ageSec <= 5 ? "just now" : `${ageSec}s ago`}`,
      cls: "bg-[#222B33] border border-[#4BE277]/40 text-[#4BE277]",
    };
  }
  return {
    label: `Last synced ${format24h(lastSyncedAt)}`,
    cls: "bg-[#222B33] border border-[#29313A] text-[#A3ACB6]",
  };
}

interface SshModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  maxWidthClass?: string;
  disableBackdropClose?: boolean;
  error?: string;
  onClearError?: () => void;
  children: React.ReactNode;
}

function SshModal({
  open,
  onClose,
  title,
  maxWidthClass = "max-w-lg",
  disableBackdropClose = false,
  error,
  onClearError,
  children,
}: SshModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const backdropPressRef = useRef(false);
  const titleId = useId();

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
    return () => {
      if (dialog.open) {
        dialog.close();
      }
    };
  }, [open]);

  if (!open) return null;

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        if (!disableBackdropClose) onClose();
      }}
      onMouseDown={(event) => {
        backdropPressRef.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        if (!disableBackdropClose && backdropPressRef.current && event.target === event.currentTarget) {
          onClose();
        }
        backdropPressRef.current = false;
      }}
      className={`m-auto border-0 bg-transparent text-inherit overscroll-contain backdrop:bg-black/75 backdrop:backdrop-blur-sm w-full ${maxWidthClass} max-h-dvh p-4 overflow-hidden`}
    >
      <div className="glass-panel rounded-xl w-full flex flex-col max-h-[90dvh]">
        <div className="mx-5 mt-5 flex shrink-0 items-center justify-between gap-2 border-b border-[#29313A] pb-3">
          <h3 id={titleId} className="font-headline text-lg text-[#DAE3EE]">
            {title}
          </h3>
          {!disableBackdropClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close"
              className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg p-2 text-[#A3ACB6] hover:bg-[#222B33] hover:text-[#DAE3EE]"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto pl-5 pr-3 [scrollbar-gutter:stable] pb-5 pt-4">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-[#FFB4AB]/40 bg-[#93000A]/30 px-3.5 py-2.5 text-xs text-[#FFB4AB] flex items-center justify-between gap-2"
          >
            <span>{error}</span>
            {onClearError && (
              <button
                type="button"
                onClick={onClearError}
                aria-label="Dismiss error"
                className="inline-flex min-h-[28px] min-w-[28px] shrink-0 items-center justify-center rounded hover:bg-[#93000A]/50"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        )}
        {children}
        </div>
      </div>
    </dialog>
  );
}

interface SshHostsPanelProps {
  refreshSignal?: number;
  onEnterCode?: () => void;
  onCountChange?: (count: number) => void;
}

export function SshHostsPanel({ refreshSignal = 0, onEnterCode, onCountChange }: SshHostsPanelProps) {
  const [hosts, setHosts] = useState<SshHost[]>([]);
  const [keys, setKeys] = useState<SshKeyGrant[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [err, setErr] = useState("");
  const [modalErr, setModalErr] = useState("");
  const [notice, setNotice] = useState("");
  const [confirmLockHostId, setConfirmLockHostId] = useState<string | null>(null);
  const [lockingHostId, setLockingHostId] = useState<string | null>(null);
  const [confirmRevokeKeyId, setConfirmRevokeKeyId] = useState<string | null>(null);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);
  const countCb = useRef(onCountChange);
  countCb.current = onCountChange;

  // Register host modal (2-step 1-command flow + optional manual fallback)
  const [showRegister, setShowRegister] = useState(false);
  const [registerOs, setRegisterOs] = useState<"linux" | "windows">("linux");
  const [showManualForm, setShowManualForm] = useState(false);
  const [slug, setSlug] = useState("");
  const [hostname, setHostname] = useState("");
  const [port, setPort] = useState("22");
  const [allowedUsers, setAllowedUsers] = useState("");
  const [hostPubkey, setHostPubkey] = useState("");
  const [registerTotp, setRegisterTotp] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Edit host modal (editable fields + confirm with TOTP)
  const [editHost, setEditHost] = useState<SshHost | null>(null);
  const [editSlug, setEditSlug] = useState("");
  const [editHostname, setEditHostname] = useState("");
  const [editPort, setEditPort] = useState("22");
  const [editAllowedUsers, setEditAllowedUsers] = useState("");
  const [editTotp, setEditTotp] = useState("");

  // One-time host token modal (after manual register or rotate)
  const [issuedToken, setIssuedToken] = useState<{ slug: string; token: string } | null>(null);
  const [strictInstall, setStrictInstall] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Connect new device modal
  const [connectHost, setConnectHost] = useState<SshHost | null>(null);

  // Rotate / delete / unlock confirmation modals (require TOTP)
  const [pendingAction, setPendingAction] = useState<{
    type: "rotate" | "delete" | "unlock";
    host: SshHost;
  } | null>(null);
  const [actionTotp, setActionTotp] = useState("");

  const origin = window.location.origin;

  const resetRegisterModal = () => {
    setModalErr("");
    setShowRegister(false);
    setShowManualForm(false);
    setSlug("");
    setHostname("");
    setPort("22");
    setAllowedUsers("");
    setHostPubkey("");
    setRegisterTotp("");
    setStrictInstall(false);
  };

  const loadAll = useCallback(async (manual = false) => {
    setErr("");
    if (manual) setRefreshing(true);
    try {
      const [hRes, kRes] = await Promise.all([
        api<{ hosts: SshHost[] }>("/api/ssh-hosts"),
        api<{ keys: SshKeyGrant[] }>("/api/ssh-keys"),
      ]);
      setHosts(hRes.hosts);
      setKeys(kRes.keys);
      setNowSec(Math.floor(Date.now() / 1000));
      countCb.current?.(hRes.hosts.length);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load SSH hosts");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshSignal]);

  useEffect(() => {
    const t = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 15_000);
    return () => window.clearInterval(t);
  }, []);

  const anyModalOpen = Boolean(showRegister || editHost || issuedToken || connectHost || pendingAction);

  async function copyText(id: string, text: string) {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      const msg = "Clipboard access denied. Select and copy the text manually.";
      if (anyModalOpen) {
        setModalErr(msg);
      } else {
        setErr(msg);
      }
    }
  }

  async function handleRegisterHost(e: React.FormEvent) {
    e.preventDefault();
    if (submitting || registerTotp.length !== 6) return;
    setSubmitting(true);
    setModalErr("");
    setErr("");
    try {
      const users = allowedUsers
        .split(/[,\s]+/)
        .map((u) => u.trim())
        .filter(Boolean);
      const res = await api<{ host: SshHost; host_token: string }>("/api/ssh-hosts", {
        method: "POST",
        body: JSON.stringify({
          slug: slug.trim().toLowerCase(),
          hostname: hostname.trim(),
          port: Number(port) || 22,
          allowed_users: users,
          host_pubkey: hostPubkey.trim(),
          totp_code: registerTotp,
        }),
      });
      setModalErr("");
      setShowRegister(false);
      setShowManualForm(false);
      setSlug("");
      setHostname("");
      setPort("22");
      setAllowedUsers("");
      setHostPubkey("");
      setRegisterTotp("");
      setStrictInstall(false);
      setIssuedToken({ slug: res.host.slug, token: res.host_token });
      await loadAll();
    } catch (e) {
      setModalErr(e instanceof Error ? e.message : "Failed to register SSH host");
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePendingHostAction(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingAction || submitting || actionTotp.length !== 6) return;
    setSubmitting(true);
    setModalErr("");
    setErr("");
    try {
      if (pendingAction.type === "rotate") {
        const res = await api<{ host_token: string }>(
          `/api/ssh-hosts/${encodeURIComponent(pendingAction.host.id)}/rotate-token`,
          {
            method: "POST",
            body: JSON.stringify({ totp_code: actionTotp }),
          },
        );
        setIssuedToken({ slug: pendingAction.host.slug, token: res.host_token });
      } else if (pendingAction.type === "unlock") {
        await api(`/api/ssh-hosts/${encodeURIComponent(pendingAction.host.id)}/unlock`, {
          method: "POST",
          body: JSON.stringify({ totp_code: actionTotp }),
        });
        setNotice(`Unlocked SSH host ${sanitizeSingleLineText(pendingAction.host.slug)}. Approved keys will resume on next sync (~30s).`);
      } else {
        await api(`/api/ssh-hosts/${encodeURIComponent(pendingAction.host.id)}`, {
          method: "DELETE",
          body: JSON.stringify({ totp_code: actionTotp }),
        });
        setNotice(`Removed SSH host ${sanitizeSingleLineText(pendingAction.host.slug)}.`);
      }
      setModalErr("");
      setPendingAction(null);
      setActionTotp("");
      await loadAll();
    } catch (e) {
      setModalErr(e instanceof Error ? e.message : "Action failed");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSaveEditHost(e: React.FormEvent) {
    e.preventDefault();
    if (!editHost || submitting || editTotp.length !== 6) return;
    setSubmitting(true);
    setModalErr("");
    setErr("");
    try {
      const users = editAllowedUsers
        .split(/[,\s]+/)
        .map((u) => u.trim())
        .filter(Boolean);
      await api(`/api/ssh-hosts/${encodeURIComponent(editHost.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          slug: editSlug.trim().toLowerCase(),
          hostname: editHostname.trim(),
          port: Number(editPort) || 22,
          allowed_users: users,
          totp_code: editTotp,
        }),
      });
      setNotice(`Saved changes for ${editSlug.trim().toLowerCase()}.`);
      setModalErr("");
      setEditHost(null);
      setEditTotp("");
      await loadAll();
    } catch (e) {
      setModalErr(e instanceof Error ? e.message : "Failed to save host changes");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLockHost(host: SshHost) {
    if (lockingHostId) return;
    setLockingHostId(host.id);
    setErr("");
    try {
      await api(`/api/ssh-hosts/${encodeURIComponent(host.id)}/lock`, { method: "POST" });
      setConfirmLockHostId(null);
      setNotice(`Locked ${sanitizeSingleLineText(host.slug)}. All NoOops SSH keys are suspended until you unlock with 2FA.`);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to lock SSH host");
    } finally {
      setLockingHostId(null);
    }
  }

  async function handleRevokeKey(key: SshKeyGrant) {
    if (revokingKeyId) return;
    setRevokingKeyId(key.id);
    setErr("");
    try {
      await api(`/api/ssh-keys/${encodeURIComponent(key.id)}`, { method: "DELETE" });
      setConfirmRevokeKeyId(null);
      setNotice(`Revoked SSH access for ${sanitizeSingleLineText(key.device_name)} (${sanitizeSingleLineText(key.linux_user)}). Takes effect on next host sync (~30s).`);
      await loadAll();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to revoke SSH key");
    } finally {
      setRevokingKeyId(null);
    }
  }

  const activeKeysByHost = new Map<string, SshKeyGrant[]>();
  for (const k of keys) {
    if (k.revoked_at) continue;
    if (k.expires_at && k.expires_at <= nowSec) continue;
    const list = activeKeysByHost.get(k.host_id) ?? [];
    list.push(k);
    activeKeysByHost.set(k.host_id, list);
  }

  const safeOrigin = origin.replace(/["']/g, "");
  const autoEnrollCmd =
    registerOs === "windows"
      ? `${strictInstall ? "$env:NOOOPS_SSH_STRICT='1'; $env:NOOOPS_KICK_ON_REVOKE='1'; " : ""}irm ${safeOrigin}/ssh-host.ps1 | iex`
      : `curl -fsSL ${safeOrigin}/ssh-host.sh | sudo ${strictInstall ? "env NOOOPS_SSH_STRICT=1 NOOOPS_KICK_ON_REVOKE=1 " : ""}bash`;

  const safeBashToken = issuedToken ? issuedToken.token.replace(/'/g, "'\\''") : "";
  const safePsToken = issuedToken ? issuedToken.token.replace(/'/g, "''") : "";
  const linuxStrictExport = strictInstall
    ? "export NOOOPS_SSH_STRICT=1 NOOOPS_KICK_ON_REVOKE=1; "
    : "";
  const installCommand = issuedToken
    ? registerOs === "windows"
      ? `${strictInstall ? "$env:NOOOPS_SSH_STRICT='1'; $env:NOOOPS_KICK_ON_REVOKE='1'; " : ""}$env:NOOOPS_HOST_TOKEN='${safePsToken}'; irm ${safeOrigin}/ssh-host.ps1 | iex`
      : `(umask 077 && printf '%s' '${safeBashToken}' > ~/.nooops_ht) && sudo bash -c 'export NOOOPS_HOST_TOKEN="$(cat "$1")"; rm -f "$1"; ${linuxStrictExport}curl -fsSL "${safeOrigin}/ssh-host.sh" | bash' _ ~/.nooops_ht; rm -f ~/.nooops_ht`
    : "";

  return (
    <div className="glass-panel rounded-xl p-4 sm:p-5 lg:p-6 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#29313A] pb-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="font-headline text-xl text-[#DAE3EE]">Your servers (SSH)</h2>
            <span className="shrink-0 whitespace-nowrap font-mono text-xs px-2.5 py-0.5 rounded-full bg-[#222B33] text-[#DAE3EE] tabular-nums">
              {hosts.length}
            </span>
          </div>
          <p className="text-xs text-[#A3ACB6] mt-1">
            Control which computers can sign in to your servers. To ask for access from a computer, run <code className="font-mono text-[#DAE3EE]">nooops ssh knock</code> on it.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto shrink-0">
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void loadAll(true)}
            className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>
          <button
            type="button"
            onClick={() => {
              setErr("");
              setModalErr("");
              setStrictInstall(false);
              setShowManualForm(false);
              setShowRegister(true);
            }}
            className="ui-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold"
          >
            <Plus className="w-3.5 h-3.5" />
            Add server
          </button>
        </div>
      </div>

      {err && (
        <div
          role="alert"
          className="rounded-lg border border-[#FFB4AB]/40 bg-[#93000A]/30 px-3.5 py-2.5 text-xs text-[#FFB4AB] flex items-center justify-between gap-2"
        >
          <span>{err}</span>
          <button type="button" onClick={() => setErr("")} aria-label="Dismiss error" className="min-h-[28px] min-w-[28px] inline-flex items-center justify-center rounded hover:bg-[#93000A]/50">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {notice && (
        <div role="status" className="rounded-lg border border-[#4BE277]/40 bg-[#222B33] px-3.5 py-2.5 text-xs text-[#4BE277] flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice("")} aria-label="Dismiss notice" className="min-h-[28px] min-w-[28px] inline-flex items-center justify-center rounded hover:bg-[#182028]">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {loading ? (
        <div className="py-6 text-center text-xs text-[#A3ACB6]">Loading SSH hosts...</div>
      ) : hosts.length === 0 ? (
        <div className="glass-well rounded-xl p-4 space-y-2">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 shrink-0 rounded-lg bg-[#182028] border border-[#29313A] flex items-center justify-center text-[#4BE277]">
              <Terminal aria-hidden="true" className="w-4 h-4" />
            </div>
            <div className="text-sm font-semibold text-[#DAE3EE]">No servers yet</div>
          </div>
          <p className="text-xs text-[#A3ACB6]">
            Click <strong className="text-[#DAE3EE]">Add server</strong> to add a Linux or Windows server with one command, then approve its code in the box above.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {hosts.map((host) => {
            const hostKeys = activeKeysByHost.get(host.id) ?? [];
            const sync = syncStatusBadge(host.last_synced_at, nowSec);
            const safeSlug = sanitizeSingleLineText(host.slug);
            const safeHostname = sanitizeSingleLineText(host.hostname);
            return (
              <div key={host.id} className="glass-well rounded-xl p-4 space-y-3.5">
                <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Terminal className="w-4 h-4 text-[#4BE277] shrink-0" />
                      <span className="font-mono text-sm font-semibold text-[#DAE3EE] whitespace-nowrap">{safeSlug}</span>
                      <span className="font-mono text-xs text-[#A3ACB6] break-all">
                        {safeHostname}:{host.port}
                      </span>
                      <span className={`shrink-0 whitespace-nowrap rounded-md px-2 py-0.5 text-[11px] font-medium ${sync.cls}`}>
                        {sync.label}
                      </span>
                      {host.locked_at && (
                        <span className="shrink-0 whitespace-nowrap rounded-md bg-[#93000A]/80 border border-[#FFB4AB]/50 px-2 py-0.5 text-[11px] font-semibold text-[#FFB4AB]">
                          LOCKED
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[#A3ACB6]">
                      <span>Allowed users:</span>
                      {host.allowed_users.map((u) => {
                        const safeUser = sanitizeSingleLineText(u);
                        return (
                          <span key={u} className="shrink-0 whitespace-nowrap rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-[#DAE3EE]">
                            {safeUser}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setModalErr("");
                        setConnectHost(host);
                      }}
                      className="ui-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold"
                    >
                      <Laptop className="w-3.5 h-3.5" />
                      Connect Device
                    </button>
                    {host.locked_at ? (
                      <button
                        type="button"
                        onClick={() => {
                          setModalErr("");
                          setPendingAction({ type: "unlock", host });
                          setActionTotp("");
                        }}
                        className="ui-btn-secondary border-[#4BE277]/40 text-[#4BE277] px-2.5 py-1.5 text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        <Lock className="w-3.5 h-3.5" />
                        Unlock Host
                      </button>
                    ) : confirmLockHostId === host.id ? (
                      <div className="inline-flex items-center gap-1.5 rounded-lg border border-[#FFB4AB]/40 bg-[#93000A]/25 px-2 py-1 text-xs">
                        <span className="text-[#FFB4AB]">Lock host?</span>
                        <button
                          type="button"
                          disabled={lockingHostId === host.id}
                          onClick={() => void handleLockHost(host)}
                          className="ui-btn-danger px-2 py-0.5 text-xs disabled:opacity-50"
                        >
                          {lockingHostId === host.id ? "Locking..." : "Yes"}
                        </button>
                        <button
                          type="button"
                          disabled={lockingHostId === host.id}
                          onClick={() => setConfirmLockHostId(null)}
                          className="ui-btn-secondary px-2 py-0.5 text-xs"
                        >
                          No
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmLockHostId(host.id)}
                        className="ui-btn-danger px-2.5 py-1.5 text-xs inline-flex items-center gap-1.5"
                      >
                        <Lock className="w-3.5 h-3.5" />
                        Lock Host
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setModalErr("");
                        setEditHost(host);
                        setEditSlug(host.slug);
                        setEditHostname(host.hostname);
                        setEditPort(String(host.port));
                        setEditAllowedUsers(host.allowed_users.join(", "));
                        setEditTotp("");
                      }}
                      className="ui-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setModalErr("");
                        setPendingAction({ type: "rotate", host });
                        setActionTotp("");
                      }}
                      className="ui-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Rotate Token
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setModalErr("");
                        setPendingAction({ type: "delete", host });
                        setActionTotp("");
                      }}
                      className="ui-btn-danger px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
                      aria-label={`Remove host ${safeSlug}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                <div className="border-t border-[#29313A] pt-3 space-y-2">
                  <div className="flex items-center justify-between text-xs text-[#A3ACB6]">
                    <span className="font-semibold text-[#DAE3EE]">Approved SSH Devices ({hostKeys.length})</span>
                    <span className="font-mono text-[11px]">root / administrator blocked</span>
                  </div>
                  {hostKeys.length === 0 ? (
                    <div className="text-xs text-[#A3ACB6] py-1">
                      No devices approved for SSH on this host yet. Click <span className="text-[#DAE3EE]">Connect Device</span> to get the 1-line knock command.
                    </div>
                  ) : (
                    <div className="divide-y divide-[#29313A] rounded-lg border border-[#29313A] bg-[#0B141C]/60">
                      {hostKeys.map((k) => (
                        <div key={k.id} className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <KeyRound className="w-3.5 h-3.5 text-[#4BE277] shrink-0" />
                              <span className="text-xs font-semibold text-[#DAE3EE]">{sanitizeSingleLineText(k.device_name)}</span>
                              <span className="rounded-md bg-[#222B33] px-2 py-0.5 font-mono text-[11px] text-[#4BE277]">
                                {sanitizeSingleLineText(k.linux_user)}
                              </span>
                              <span className="text-[11px] text-[#A3ACB6]">
                                {k.expires_at ? `Expires ${format24h(k.expires_at)}` : "Until revoked"}
                              </span>
                            </div>
                            <div className="font-mono text-[11px] text-[#A3ACB6] truncate">{sanitizeSingleLineText(k.fingerprint)}</div>
                          </div>
                          {confirmRevokeKeyId === k.id ? (
                            <div className="inline-flex items-center gap-1.5 self-start sm:self-auto text-xs">
                              <span className="text-[#FFB4AB]">Sure?</span>
                              <button
                                type="button"
                                disabled={revokingKeyId === k.id}
                                onClick={() => void handleRevokeKey(k)}
                                className="ui-btn-danger px-2.5 py-1 text-xs disabled:opacity-50"
                              >
                                {revokingKeyId === k.id ? "Revoking..." : "Yes"}
                              </button>
                              <button
                                type="button"
                                disabled={revokingKeyId === k.id}
                                onClick={() => setConfirmRevokeKeyId(null)}
                                className="ui-btn-secondary px-2.5 py-1 text-xs"
                              >
                                No
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeKeyId(k.id)}
                              className="self-start sm:self-auto ui-btn-danger px-2.5 py-1 text-xs"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Register Host Modal */}
      <SshModal
        open={showRegister}
        onClose={resetRegisterModal}
        title="Register SSH Host"
        maxWidthClass="max-w-xl"
        error={modalErr}
        onClearError={() => setModalErr("")}
      >
        <div className="space-y-3">
          <div className="text-xs text-[#A3ACB6]">
            <strong className="text-[#DAE3EE]">Step 1:</strong> Run this command on your Linux or Windows server. It auto-detects the host key and prints an 8-character code.
          </div>
          <div className="flex flex-wrap gap-1.5">
            {(["linux", "windows"] as const).map((osKey) => (
              <button
                key={osKey}
                type="button"
                onClick={() => setRegisterOs(osKey)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium border ${
                  registerOs === osKey
                    ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                    : "border-[#29313A] text-[#A3ACB6] hover:text-[#DAE3EE]"
                }`}
              >
                {osKey === "linux" ? "Linux (bash)" : "Windows (Admin PowerShell)"}
              </button>
            ))}
          </div>
          <div className="space-y-1.5">
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => setStrictInstall(false)}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium border ${
                  !strictInstall
                    ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                    : "border-[#29313A] text-[#A3ACB6]"
                }`}
              >
                Additive Mode (Safe)
              </button>
              <button
                type="button"
                onClick={() => setStrictInstall(true)}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium border ${
                  strictInstall
                    ? "bg-[#222B33] border-[#FFB95F] text-[#FFB95F]"
                    : "border-[#29313A] text-[#A3ACB6]"
                }`}
              >
                Strict Mode + Kick on Revoke
              </button>
            </div>
            <p className="text-[11px] text-[#A3ACB6]">
              {strictInstall
                ? "Strict Mode ignores ~/.ssh/authorized_keys (only NoOops-managed and emergency keys work) and disconnects sessions when revoked."
                : "Additive Mode keeps your existing ~/.ssh/authorized_keys intact while syncing NoOops-approved keys."}
            </p>
          </div>
          <div className="glass-well rounded-lg p-3 flex items-center justify-between gap-2">
            <code className="font-mono text-xs text-[#4BE277] break-all select-all">{autoEnrollCmd}</code>
            <button
              type="button"
              onClick={() => void copyText("auto-enroll", autoEnrollCmd)}
              className="ui-btn-primary shrink-0 px-3 py-1.5 text-xs font-semibold inline-flex items-center gap-1"
            >
              {copiedId === "auto-enroll" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedId === "auto-enroll" ? "Copied" : "Copy"}
            </button>
          </div>
          <div className="flex items-center justify-between gap-2 pt-1">
            <span className="text-xs text-[#A3ACB6]">
              <strong className="text-[#DAE3EE]">Step 2:</strong> Tap the push notification on your phone, or paste the printed code in the box at the top of this page.
            </span>
            {onEnterCode && (
              <button
                type="button"
                onClick={() => {
                  setModalErr("");
                  setShowRegister(false);
                  onEnterCode();
                }}
                className="ui-btn-secondary shrink-0 px-3 py-1.5 text-xs font-semibold"
              >
                Enter code
              </button>
            )}
          </div>
        </div>

        <div className="border-t border-[#29313A] pt-3">
          <button
            type="button"
            onClick={() => setShowManualForm((v) => !v)}
            className="text-xs text-[#A3ACB6] hover:text-[#DAE3EE] underline"
          >
            {showManualForm ? "Hide manual registration form" : "Or register manually (paste host public key)"}
          </button>
        </div>

        {showManualForm && (
          <form onSubmit={handleRegisterHost} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="ssh-reg-slug" className="block text-xs text-[#A3ACB6] mb-1">
                  Host alias (slug)
                </label>
                <input
                  id="ssh-reg-slug"
                  required
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                  placeholder="devbox"
                  className="ui-input w-full px-3 py-2 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="ssh-reg-port" className="block text-xs text-[#A3ACB6] mb-1">
                  SSH Port
                </label>
                <input
                  id="ssh-reg-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  className="ui-input w-full px-3 py-2 text-xs font-mono"
                />
              </div>
            </div>
            <div>
              <label htmlFor="ssh-reg-hostname" className="block text-xs text-[#A3ACB6] mb-1">
                Hostname or IP
              </label>
              <input
                id="ssh-reg-hostname"
                required
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="devbox.example.ts.net or 192.168.1.50"
                className="ui-input w-full px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="ssh-reg-users" className="block text-xs text-[#A3ACB6] mb-1">
                Allowed users (comma-separated, never root/administrator)
              </label>
              <input
                id="ssh-reg-users"
                required
                value={allowedUsers}
                onChange={(e) => setAllowedUsers(e.target.value)}
                placeholder="deploy, ubuntu"
                className="ui-input w-full px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="ssh-reg-pubkey" className="block text-xs text-[#A3ACB6] mb-1">
                Server ED25519 host public key
              </label>
              <textarea
                id="ssh-reg-pubkey"
                required
                rows={2}
                value={hostPubkey}
                onChange={(e) => setHostPubkey(e.target.value)}
                placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..."
                className="ui-input w-full px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="ssh-reg-totp" className="block text-xs text-[#A3ACB6] mb-1">
                6-digit authenticator code (TOTP)
              </label>
              <input
                id="ssh-reg-totp"
                required
                autoComplete="one-time-code"
                inputMode="numeric"
                value={registerTotp}
                onChange={(e) => setRegisterTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="000 000"
                className="ui-code-input w-full py-2.5"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setModalErr("");
                  setShowRegister(false);
                }}
                className="ui-btn-secondary px-3 py-2 text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting || registerTotp.length !== 6}
                className="ui-btn-primary px-4 py-2 text-xs font-semibold disabled:opacity-40"
              >
                {submitting ? "Registering..." : "Confirm & Register Host"}
              </button>
            </div>
          </form>
        )}
      </SshModal>

      {/* Edit Host Modal */}
      <SshModal
        open={Boolean(editHost)}
        onClose={() => {
          setModalErr("");
          setEditHost(null);
        }}
        title={editHost ? `Edit ${sanitizeSingleLineText(editHost.slug)}` : "Edit SSH Host"}
        maxWidthClass="max-w-lg"
        error={modalErr}
        onClearError={() => setModalErr("")}
      >
        {editHost && (
          <form onSubmit={handleSaveEditHost} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="ssh-edit-slug" className="block text-xs text-[#A3ACB6] mb-1">
                  Host alias (slug)
                </label>
                <input
                  id="ssh-edit-slug"
                  required
                  value={editSlug}
                  onChange={(e) => setEditSlug(e.target.value)}
                  className="ui-input w-full px-3 py-2 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="ssh-edit-port" className="block text-xs text-[#A3ACB6] mb-1">
                  SSH Port
                </label>
                <input
                  id="ssh-edit-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={editPort}
                  onChange={(e) => setEditPort(e.target.value)}
                  className="ui-input w-full px-3 py-2 text-xs font-mono"
                />
              </div>
            </div>
            <div>
              <label htmlFor="ssh-edit-hostname" className="block text-xs text-[#A3ACB6] mb-1">
                Hostname or IP
              </label>
              <input
                id="ssh-edit-hostname"
                required
                value={editHostname}
                onChange={(e) => setEditHostname(e.target.value)}
                className="ui-input w-full px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="ssh-edit-users" className="block text-xs text-[#A3ACB6] mb-1">
                Allowed users (comma-separated, never root/administrator)
              </label>
              <input
                id="ssh-edit-users"
                required
                value={editAllowedUsers}
                onChange={(e) => setEditAllowedUsers(e.target.value)}
                className="ui-input w-full px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="ssh-edit-totp" className="block text-xs text-[#A3ACB6] mb-1">
                6-digit authenticator code (TOTP) to confirm changes
              </label>
              <input
                id="ssh-edit-totp"
                required
                autoComplete="one-time-code"
                inputMode="numeric"
                value={editTotp}
                onChange={(e) => setEditTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="000 000"
                className="ui-code-input w-full py-2.5"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setModalErr("");
                  setEditHost(null);
                }}
                className="ui-btn-secondary px-3 py-2 text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting || editTotp.length !== 6}
                className="ui-btn-primary px-4 py-2 text-xs font-semibold disabled:opacity-40"
              >
                {submitting ? "Saving..." : "Confirm & Save"}
              </button>
            </div>
          </form>
        )}
      </SshModal>

      {/* One-time Host Setup Token Modal */}
      <SshModal
        open={Boolean(issuedToken)}
        onClose={() => {
          setModalErr("");
          setIssuedToken(null);
        }}
        title={issuedToken ? `Set up ${sanitizeSingleLineText(issuedToken.slug)}` : "Set up SSH Host"}
        maxWidthClass="max-w-xl"
        disableBackdropClose={true}
        error={modalErr}
        onClearError={() => setModalErr("")}
      >
        {issuedToken && (
          <>
            <div className="rounded-lg border border-[#FFB95F]/40 bg-[#222B33] p-3 text-xs text-[#FFB95F] flex gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#FFB95F]" />
              <span>
                This host sync token is shown once. It can only read approved SSH public keys for <strong>{sanitizeSingleLineText(issuedToken.slug)}</strong> (zero access to vault secrets). On Linux, the command below writes a temporary <code className="font-mono">0600</code> file via shell builtin <code className="font-mono">printf</code> so the token never appears in <code className="font-mono">ps aux</code>.
              </span>
            </div>
            <div className="space-y-2">
              <div className="flex flex-wrap gap-1.5">
                {(["linux", "windows"] as const).map((osKey) => (
                  <button
                    key={osKey}
                    type="button"
                    onClick={() => setRegisterOs(osKey)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium border ${
                      registerOs === osKey
                        ? "bg-[#222B33] border-[#4BE277] text-[#4BE277]"
                        : "border-[#29313A] text-[#A3ACB6]"
                    }`}
                  >
                    {osKey === "linux" ? "Linux (bash)" : "Windows (Admin PowerShell)"}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setStrictInstall((v) => !v)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium border ${
                    strictInstall
                      ? "bg-[#222B33] border-[#FFB95F] text-[#FFB95F]"
                      : "border-[#29313A] text-[#A3ACB6]"
                  }`}
                >
                  {strictInstall ? "Strict Mode + Kick: ON" : "Additive Mode (Safe)"}
                </button>
              </div>
              <p className="text-[11px] text-[#A3ACB6]">
                {strictInstall
                  ? "Strict Mode ignores ~/.ssh/authorized_keys outside NoOops-managed and emergency keys, and disconnects revoked sessions."
                  : "Additive Mode preserves existing ~/.ssh/authorized_keys entries."}
              </p>
              <div className="glass-well rounded-lg p-3 flex items-start justify-between gap-2">
                <code className="font-mono text-xs text-[#4BE277] break-all select-all">{installCommand}</code>
                <CopyButton
                  text={installCommand}
                  sensitive
                  ariaLabel="Copy host setup command"
                  className="ui-btn-secondary shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#29313A] pt-3">
              <span className="text-[11px] text-[#A3ACB6]">Make sure you copied the command before closing.</span>
              <button
                type="button"
                onClick={() => {
                  setModalErr("");
                  setIssuedToken(null);
                  setStrictInstall(false);
                }}
                className="ui-btn-primary px-4 py-2 text-xs font-semibold"
              >
                I saved this command · Done
              </button>
            </div>
          </>
        )}
      </SshModal>

      {/* Connect New Device Modal */}
      <SshModal
        open={Boolean(connectHost)}
        onClose={() => {
          setModalErr("");
          setConnectHost(null);
        }}
        title={connectHost ? `Connect a device to ${sanitizeSingleLineText(connectHost.slug)}` : "Connect a device"}
        maxWidthClass="max-w-lg"
        error={modalErr}
        onClearError={() => setModalErr("")}
      >
        {connectHost && (
          <>
            <div className="space-y-2">
              <div className="text-xs text-[#A3ACB6]">
                Run this on any Windows, macOS, or Linux device you want to grant SSH access to, then approve the code in the box at the top of this page (or on your phone):
              </div>
              {(() => {
                const safeConnectSlug = sanitizeSingleLineText(connectHost.slug);
                const cmd = `nooops ssh knock ${safeConnectSlug}${origin !== "https://app.nooops.dev" ? ` --url ${origin}` : ""}`;
                return (
                  <div className="glass-well rounded-lg p-3 flex items-center justify-between gap-2">
                    <code className="font-mono text-xs text-[#4BE277] break-all select-all">{cmd}</code>
                    <button
                      type="button"
                      onClick={() => void copyText("knock-cmd", cmd)}
                      className="ui-btn-secondary shrink-0 px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
                    >
                      {copiedId === "knock-cmd" ? <Check className="w-3.5 h-3.5 text-[#4BE277]" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedId === "knock-cmd" ? "Copied" : "Copy"}
                    </button>
                  </div>
                );
              })()}
              <div className="rounded-lg border border-[#29313A] bg-[#182028]/80 p-3 text-[11px] text-[#A3ACB6]">
                <strong className="text-[#DAE3EE]">Using WSL on Windows?</strong> Windows PowerShell and WSL keep separate <code className="font-mono">~/.ssh</code> folders. Run this command inside the same shell you plan to run <code className="font-mono">ssh {sanitizeSingleLineText(connectHost.slug)}</code> from.
              </div>
            </div>
            <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
              {onEnterCode && (
                <button
                  type="button"
                  onClick={() => {
                    setModalErr("");
                    setConnectHost(null);
                    onEnterCode();
                  }}
                  className="ui-btn-primary px-3.5 py-2 text-xs font-semibold"
                >
                  Enter code
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setModalErr("");
                  setConnectHost(null);
                }}
                className="ui-btn-secondary px-3 py-2 text-xs"
              >
                Close
              </button>
            </div>
          </>
        )}
      </SshModal>

      {/* Rotate Token / Unlock / Delete Host TOTP Confirmation Modal */}
      <SshModal
        open={Boolean(pendingAction)}
        onClose={() => {
          setModalErr("");
          setActionTotp("");
          setPendingAction(null);
        }}
        title={
          pendingAction
            ? pendingAction.type === "rotate"
              ? `Rotate token for ${sanitizeSingleLineText(pendingAction.host.slug)}`
              : pendingAction.type === "unlock"
                ? `Unlock host ${sanitizeSingleLineText(pendingAction.host.slug)}`
                : `Remove host ${sanitizeSingleLineText(pendingAction.host.slug)}`
            : "Confirm Host Action"
        }
        maxWidthClass="max-w-md"
        error={modalErr}
        onClearError={() => setModalErr("")}
      >
        {pendingAction && (
          <>
            <p className="text-xs text-[#A3ACB6]">
              {pendingAction.type === "rotate"
                ? "The previous host token will immediately stop working until you re-run the setup command on the server."
                : pendingAction.type === "unlock"
                  ? "Unlocking restores all active, non-revoked SSH keys for this host on the next sync."
                  : "Removing this host also deletes all associated SSH key grants from NoOops."}
            </p>
            <form onSubmit={handlePendingHostAction} className="space-y-3">
              <div>
                <label htmlFor="ssh-action-totp" className="block text-xs text-[#A3ACB6] mb-1">
                  6-digit authenticator code (TOTP)
                </label>
                <input
                  id="ssh-action-totp"
                  required
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  value={actionTotp}
                  onChange={(e) => setActionTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  placeholder="000 000"
                  className="ui-code-input w-full py-2.5"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setModalErr("");
                    setActionTotp("");
                    setPendingAction(null);
                  }}
                  className="ui-btn-secondary px-3 py-2 text-xs"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting || actionTotp.length !== 6}
                  className={`px-4 py-2 rounded-lg text-xs font-semibold disabled:opacity-40 ${
                    pendingAction.type === "delete"
                      ? "ui-btn-danger"
                      : "ui-btn-primary"
                  }`}
                >
                  {submitting
                    ? "Working..."
                    : pendingAction.type === "rotate"
                      ? "Rotate Token"
                      : pendingAction.type === "unlock"
                        ? "Unlock Host"
                        : "Remove Host"}
                </button>
              </div>
            </form>
          </>
        )}
      </SshModal>
    </div>
  );
}
