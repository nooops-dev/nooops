// Ed25519 signing keys in the vault: form to generate/import one, and rows in the vault table.
// Private key material stays encrypted on the server and is never returned to the browser.
import { useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { api } from "../api.js";
import { formatDateIntl, type UnitSystem } from "../dates.js";
import { CopyButton } from "./CopyButton.js";
import { Dropdown, type DropdownGroup } from "./Dropdown.js";
import { KeyRound, Pause, Play, RefreshCw, ShieldCheck, Trash2 } from "./icons.js";
import { placeKey, type Place } from "./VaultItems.js";

export type SigningKeyPreset = "openface-witness" | "raw-prefixed";

export interface SigningKeyItem {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  name: string;
  preset: SigningKeyPreset;
  algorithm: "ed25519";
  public_key_hex: string;
  config: { witness_id?: string; prefix?: string; allow_legacy_v1?: boolean; require_approval?: boolean };
  rate_per_minute: number;
  enabled: boolean;
  version: number;
  last_signed_at: number | null;
  sign_count: number;
  created_at: number;
  updated_at: number;
}

interface OpenFaceStatus {
  registered: boolean;
  witness_id?: string;
  configured_witness_id?: string;
  witness_id_matches?: boolean;
  public_key_hex?: string;
  status?: string;
  tier?: number | string | null;
  error?: string;
}

const NAME_MAX = 80;
const ROW_BUTTON =
  "h-9 lg:h-7 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0";

const PRESET_GROUPS: DropdownGroup<SigningKeyPreset>[] = [
  {
    title: "Signing preset",
    options: [
      { value: "openface-witness", label: "OpenFace Witness" },
      { value: "raw-prefixed", label: "Prefixed Ed25519 (arbitrary domain prefix)" },
    ],
  },
];

const readPlace = (key: string): Place => {
  const [org_id, repo_id, env_id] = key.split("|");
  return { org_id: org_id!, repo_id: repo_id || null, env_id: env_id || null };
};
const errorText = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);
const shortHex = (hex: string) => (hex.length > 16 ? `${hex.slice(0, 8)}...${hex.slice(-8)}` : hex);
const presetLabel = (preset: SigningKeyPreset) =>
  preset === "openface-witness" ? "OpenFace Witness" : "Prefixed Ed25519";

interface FormProps {
  existing?: SigningKeyItem;
  place: Place;
  places?: DropdownGroup<string>[];
  checkSession: () => Promise<boolean>;
  onDraft: (unsaved: boolean) => void;
  onCancel: () => void;
  onSaved: (created?: SigningKeyItem) => Promise<void>;
}

export function SigningKeyForm({ existing, place, places, checkSession, onDraft, onCancel, onSaved }: FormProps) {
  const id = useId();
  const [preset, setPreset] = useState<SigningKeyPreset>(existing?.preset ?? "openface-witness");
  const [name, setName] = useState(existing?.name ?? "");
  const [witnessId, setWitnessId] = useState(existing?.config?.witness_id ?? "");
  const [prefix, setPrefix] = useState(existing?.config?.prefix ?? "");
  const [allowLegacyV1, setAllowLegacyV1] = useState(existing?.config?.allow_legacy_v1 === true);
  const [requireApproval, setRequireApproval] = useState(existing?.config?.require_approval === true);
  const [totpCode, setTotpCode] = useState("");
  const [mode, setMode] = useState<"generate" | "import">("generate");
  const [privateKeyHex, setPrivateKeyHex] = useState("");
  const [ratePerMinute, setRatePerMinute] = useState(String(existing?.rate_per_minute ?? 60));
  const [where, setWhere] = useState(placeKey(place));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const isWitness = preset === "openface-witness";
  const nameTooLong = [...name.trim()].length > NAME_MAX;
  const cleanRate = ratePerMinute.trim() === "" ? 60 : Number(ratePerMinute);
  const rateValid = Number.isInteger(cleanRate) && cleanRate >= 0 && cleanRate <= 6000;
  const configValid = isWitness ? /^[A-Za-z0-9._-]{1,64}$/.test(witnessId.trim()) : prefix.trim().length >= 2;
  const keyHexTrim = privateKeyHex.trim().toLowerCase();
  const keyValid = existing || mode === "generate" || /^[0-9a-f]{64}$/.test(keyHexTrim) || /^[0-9a-f]{128}$/.test(keyHexTrim);

  const scopeChanged = Boolean(existing && where !== placeKey(place));
  const rateWeakened = Boolean(
    existing &&
      existing.rate_per_minute > 0 &&
      (cleanRate === 0 || cleanRate > existing.rate_per_minute),
  );
  const approvalDisabled = Boolean(existing && existing.config?.require_approval === true && !requireApproval);
  const needsStepUp = scopeChanged || rateWeakened || approvalDisabled;

  const unsaved = existing
    ? name !== existing.name ||
      requireApproval !== (existing.config?.require_approval === true) ||
      ratePerMinute !== String(existing.rate_per_minute) ||
      where !== placeKey(place)
    : Boolean(name.trim() || witnessId.trim() || prefix || privateKeyHex.trim());

  useEffect(() => {
    onDraft(unsaved);
    return () => onDraft(false);
  }, [unsaved]);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (busy || !rateValid || !configValid || !keyValid || (needsStepUp && totpCode.length !== 6)) return;
    setBusy(true);
    setErr("");
    try {
      if (!(await checkSession())) return;
      const config = isWitness
        ? {
            witness_id: witnessId.trim(),
            ...(!existing ? { allow_legacy_v1: allowLegacyV1 } : {}),
            ...(requireApproval ? { require_approval: true } : {}),
          }
        : {
            prefix,
            ...(requireApproval ? { require_approval: true } : {}),
          };
      if (existing) {
        await api(`/api/signing-keys/${encodeURIComponent(existing.id)}`, {
          method: "PATCH",
          body: JSON.stringify({
            name: name.trim(),
            ...readPlace(where),
            config,
            rate_per_minute: cleanRate,
            ...(needsStepUp ? { totp_code: totpCode } : {}),
          }),
        });
        setTotpCode("");
        await onSaved();
      } else {
        const res = await api<{ signing_key: SigningKeyItem }>("/api/signing-keys", {
          method: "POST",
          body: JSON.stringify({
            ...place,
            name: name.trim(),
            preset,
            config,
            mode,
            ...(mode === "import" ? { private_key_hex: keyHexTrim } : {}),
            rate_per_minute: cleanRate,
          }),
        });
        setPrivateKeyHex("");
        await onSaved(res.signing_key);
      }
    } catch (ex) {
      setErr(errorText(ex, "Could not save signing key"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="space-y-3">
      {!existing && (
        <div>
          <label htmlFor={`${id}-preset`} className="mb-1 block text-xs text-[#A3ACB6]">Preset</label>
          <Dropdown
            id={`${id}-preset`}
            value={preset}
            groups={PRESET_GROUPS}
            onChange={(next) => {
              setPreset(next);
              setErr("");
            }}
            className="w-full px-3 py-2 text-sm sm:w-96"
          />
        </div>
      )}

      <div>
        <label htmlFor={`${id}-name`} className="mb-1 block text-xs text-[#A3ACB6]">Name</label>
        <input
          id={`${id}-name`}
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoComplete="off"
          placeholder={isWitness ? "e.g. Primary OpenFace Witness" : "e.g. Release manifest signer"}
          className="ui-input w-full px-3 py-2 text-sm"
          required
        />
        {nameTooLong && <p role="alert" className="mt-1 text-xs text-[#FFB4AB]">Keep the name under {NAME_MAX} characters.</p>}
      </div>

      {isWitness ? (
        <div>
          <label htmlFor={`${id}-witness`} className="mb-1 block text-xs text-[#A3ACB6]">Witness ID</label>
          <input
            id={`${id}-witness`}
            value={witnessId}
            onChange={(e) => setWitnessId(e.target.value)}
            disabled={Boolean(existing)}
            autoComplete="off"
            spellCheck={false}
            placeholder="e.g. my-witness-node"
            className="ui-input w-full px-3 py-2 font-mono text-sm sm:w-80 disabled:opacity-60"
            required
          />
          <p className="mt-1 text-xs text-[#A3ACB6]">
            {existing
              ? "Fixed for this keypair. Create a new key to change the witness ID."
              : "Used in the OpenFace v2 attestation domain string. Letters, numbers, dots, underscores, and hyphens only."}
          </p>
          {!existing && (
            <label className="mt-2 flex items-center gap-2 text-xs text-[#A3ACB6]">
              <input
                type="checkbox"
                checked={allowLegacyV1}
                onChange={(e) => setAllowLegacyV1(e.target.checked)}
                className="rounded border-[#29313A] bg-[#0B141B]"
              />
              <span><strong>OpenFace compatibility (v1 + v2)</strong>. Required for the OpenFace catalog.
                The v1 signature covers only the digest. Use a dedicated key. This choice is permanent.
                Leave unchecked for v2 only.</span>
            </label>
          )}
        </div>
      ) : (
        <div>
          <label htmlFor={`${id}-prefix`} className="mb-1 block text-xs text-[#A3ACB6]">Required message prefix</label>
          <input
            id={`${id}-prefix`}
            value={prefix}
            onChange={(e) => setPrefix(e.target.value)}
            disabled={Boolean(existing)}
            autoComplete="off"
            spellCheck={false}
            placeholder="e.g. my-app-v1:"
            className="ui-input w-full px-3 py-2 font-mono text-sm sm:w-80 disabled:opacity-60"
            required
          />
          <p className="mt-1 text-xs text-[#A3ACB6]">
            {existing
              ? "Fixed for this keypair. Create a new key to change the required prefix."
              : "Signing requests are refused unless the payload starts with this exact UTF-8 prefix (2+ chars, no reserved protocol markers)."}
          </p>
        </div>
      )}

      <label className="flex items-center gap-2 text-xs text-[#A3ACB6]">
        <input
          type="checkbox"
          checked={requireApproval}
          onChange={(e) => setRequireApproval(e.target.checked)}
          className="rounded border-[#29313A] bg-[#0B141B]"
        />
        Require phone/dashboard approval before each signature
      </label>

      {needsStepUp && (
        <div>
          <label htmlFor={`${id}-totp`} className="mb-1 block text-xs text-[#A3ACB6]">
            Authenticator code (required to move scope, raise rate limit, or disable approval hold)
          </label>
          <input
            id={`${id}-totp`}
            autoComplete="one-time-code"
            inputMode="numeric"
            value={totpCode}
            onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
            placeholder="000 000"
            className="ui-code-input w-40"
            required
          />
        </div>
      )}

      {!existing && (
        <div className="space-y-2.5">
          <div role="group" aria-label="Key source" className="grid grid-cols-2 gap-1.5 rounded-lg p-1 text-xs glass-well sm:max-w-xs">
            {(
              [
                ["generate", "Generate new key"],
                ["import", "Import existing"],
              ] as const
            ).map(([next, label]) => (
              <button
                key={next}
                type="button"
                aria-pressed={mode === next}
                onClick={() => {
                  setMode(next);
                  setErr("");
                }}
                className={`min-h-[34px] lg:min-h-0 rounded-md py-1.5 font-medium transition ${
                  mode === next ? "bg-[#182028] text-[#DAE3EE]" : "text-[#A3ACB6] hover:text-[#DAE3EE]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {mode === "import" && (
            <div>
              <label htmlFor={`${id}-priv`} className="mb-1 block text-xs text-[#A3ACB6]">Private key hex (64 or 128 chars)</label>
              <input
                id={`${id}-priv`}
                type="password"
                value={privateKeyHex}
                onChange={(e) => setPrivateKeyHex(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="Paste 64-hex seed or 128-hex Go Ed25519 key"
                className="ui-input w-full px-3 py-2 font-mono text-sm"
                required
              />
              {privateKeyHex.trim() && !keyValid && (
                <p role="alert" className="mt-1 text-xs text-[#FFB4AB]">
                  Enter exactly 64 hex characters (seed) or 128 hex characters (seed + public key).
                </p>
              )}
            </div>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-end gap-4">
        <div>
          <label htmlFor={`${id}-rate`} className="mb-1 block text-xs text-[#A3ACB6]">Rate limit (signs/min per device)</label>
          <input
            id={`${id}-rate`}
            type="number"
            min={0}
            max={6000}
            value={ratePerMinute}
            onChange={(e) => setRatePerMinute(e.target.value)}
            className="ui-input w-36 px-3 py-2 font-mono text-sm"
          />
          {!rateValid && <p role="alert" className="mt-1 text-xs text-[#FFB4AB]">Use a whole number from 0 to 6000.</p>}
        </div>

        {existing && places && (
          <div className="min-w-[14rem] flex-1 sm:max-w-xs">
            <label htmlFor={`${id}-place`} className="mb-1 block text-xs text-[#A3ACB6]">Kept in</label>
            <Dropdown id={`${id}-place`} value={where} groups={places} onChange={setWhere} className="w-full px-3 py-2 text-sm" />
          </div>
        )}
      </div>

      {!existing && (
        <p className="max-w-[44rem] text-xs text-[#A3ACB6]">
          The private key stays encrypted on the server and never leaves the vault. Paired devices request signatures through{" "}
          <span className="font-mono text-[#DAE3EE]">POST /api/sign/&lt;id&gt;</span> under your device scope and policy rules.
        </p>
      )}
      {err && <p role="alert" className="text-sm text-[#FFB4AB]">{err}</p>}
      <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
        <button type="button" disabled={busy} onClick={onCancel} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
        <button
          type="submit"
          disabled={
            busy ||
            !place.org_id ||
            !name.trim() ||
            nameTooLong ||
            !configValid ||
            !keyValid ||
            !rateValid ||
            Boolean(needsStepUp && totpCode.length !== 6) ||
            Boolean(existing && !unsaved)
          }
          className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50"
        >
          {busy ? "Saving..." : existing ? "Save changes" : mode === "import" ? "Import signing key" : "Generate signing key"}
        </button>
      </div>
    </form>
  );
}

interface RowProps {
  item: SigningKeyItem;
  where: string;
  showWhere: boolean;
  tight: boolean;
  columns: number;
  units: UnitSystem;
  places: DropdownGroup<string>[];
  sessionNotice: ReactNode;
  checkSession: () => Promise<boolean>;
  onDraft: (unsaved: boolean) => void;
  onChanged: () => Promise<void>;
}

export function SigningKeyRow({
  item,
  where,
  showWhere,
  tight,
  columns,
  units,
  places,
  sessionNotice,
  checkSession,
  onDraft,
  onChanged,
}: RowProps) {
  const [panel, setPanel] = useState<"details" | "edit" | "delete" | "resume" | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [statusLoading, setStatusLoading] = useState(false);
  const [ofStatus, setOfStatus] = useState<OpenFaceStatus | null>(null);

  const isWitness = item.preset === "openface-witness";
  const endpoint = `${window.location.origin}/api/sign/${item.id}`;
  const curlExample = isWitness
    ? `curl -sS -X POST "${endpoint}" -H "Authorization: Bearer $NOOOPS_DEVICE_TOKEN" -H "Content-Type: application/json" -d '{"digest_hex":"<64-hex-sha256>"}'`
    : `curl -sS -X POST "${endpoint}" -H "Authorization: Bearer $NOOOPS_DEVICE_TOKEN" -H "Content-Type: application/json" -d '{"message_b64":"<base64-payload>"}'`;

  function show(next: typeof panel) {
    setPanel(next);
    setCode("");
    setErr("");
  }

  async function toggleEnabled() {
    if (busy) return;
    if (!item.enabled) {
      show(panel === "resume" ? null : "resume");
      return;
    }
    setBusy(true);
    setErr("");
    try {
      await api(`/api/signing-keys/${encodeURIComponent(item.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: false }),
      });
      await onChanged();
    } catch (ex) {
      setErr(errorText(ex, "Could not update signing key"));
    } finally {
      setBusy(false);
    }
  }

  async function resumeKey(e: FormEvent) {
    e.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setErr("");
    try {
      await api(`/api/signing-keys/${encodeURIComponent(item.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: true, totp_code: code }),
      });
      setCode("");
      show(null);
      await onChanged();
    } catch (ex) {
      setErr(errorText(ex, "Could not resume signing key"));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  async function checkOpenFace() {
    if (statusLoading) return;
    setStatusLoading(true);
    setOfStatus(null);
    setErr("");
    try {
      const res = await api<OpenFaceStatus>(`/api/signing-keys/${encodeURIComponent(item.id)}/openface-status`);
      setOfStatus(res);
    } catch (ex) {
      setOfStatus({ registered: false, error: errorText(ex, "Could not check OpenFace registry") });
    } finally {
      setStatusLoading(false);
    }
  }

  async function remove(e: FormEvent) {
    e.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setErr("");
    try {
      await api(`/api/signing-keys/${encodeURIComponent(item.id)}`, {
        method: "DELETE",
        body: JSON.stringify({ totp_code: code }),
      });
      await onChanged();
    } catch (ex) {
      setErr(errorText(ex, "Could not delete signing key"));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const editButton = (className: string) => (
    <button
      type="button"
      onClick={() => show(panel === "edit" ? null : "edit")}
      aria-expanded={panel === "edit"}
      aria-label={`${panel === "edit" ? "Editing" : "Edit"} ${item.name}`}
      className={`${className} px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs items-center whitespace-nowrap shrink-0`}
    >
      {panel === "edit" ? "Editing" : "Edit"}
    </button>
  );

  const deleteButton = (className: string) => (
    <button
      type="button"
      onClick={() => show(panel === "delete" ? null : "delete")}
      aria-expanded={panel === "delete"}
      aria-label={`Delete ${item.name}`}
      title="Delete"
      className={`${className} rounded-lg bg-[#182028] border border-[#29313A] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6] items-center justify-center shrink-0`}
    >
      <Trash2 className="w-3.5 h-3.5" />
    </button>
  );

  const facts = `${presetLabel(item.preset)} · ${item.sign_count} ${item.sign_count === 1 ? "sign" : "signs"}`;

  return (
    <>
      <tr className="block lg:table-row p-3 lg:p-0 space-y-2 lg:space-y-0 transition-[background-color] duration-100 hover:bg-[#222B33]/70">
        <td className="block lg:table-cell lg:px-4 lg:py-3.5">
          <div className="flex items-center gap-2.5 lg:gap-3 min-w-0">
            <div className="w-8 h-8 rounded flex items-center justify-center shrink-0 border bg-[#182028] border-[#29313A] text-[#4BE277]">
              <KeyRound aria-hidden="true" className="w-4 h-4" />
            </div>
            <div className="flex flex-col min-w-0 flex-1">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-sm font-semibold text-[#DAE3EE] truncate" title={item.name}>{item.name}</span>
                {!item.enabled && (
                  <span className="rounded-md bg-[#222B33] px-2 py-0.5 text-xs text-[#FFB95F] shrink-0">
                    Paused
                  </span>
                )}
              </div>
              {showWhere && (
                <span className={`text-xs text-[#A3ACB6] truncate ${tight ? "2xl:hidden" : "xl:hidden"}`}>{where}</span>
              )}
              <span className="mt-1 text-[11px] text-[#A3ACB6] tabular-nums">
                <span className={tight ? "2xl:hidden" : "lg:hidden"}>{facts} · </span>
                <span className="font-mono">{shortHex(item.public_key_hex)}</span>
                {" · "}
                {item.last_signed_at
                  ? `Signed ${formatDateIntl(item.last_signed_at * 1000, units)}`
                  : `Added ${formatDateIntl(item.created_at * 1000, units)}`}
              </span>
            </div>
            <div className="flex lg:hidden items-center gap-1.5 shrink-0">
              {editButton("inline-flex h-8")}
              {deleteButton("inline-flex w-8 h-8")}
            </div>
          </div>
        </td>
        {showWhere && (
          <td className={`${tight ? "hidden 2xl:table-cell" : "hidden xl:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] max-w-[180px] truncate`}>
            {where}
          </td>
        )}
        <td className={`${tight ? "hidden 2xl:table-cell" : "hidden lg:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap`}>
          {facts}
        </td>
        <td className="block lg:table-cell lg:px-4 lg:py-3.5 whitespace-nowrap">
          <div className="flex items-center lg:justify-end gap-2 lg:gap-1.5">
            {editButton("hidden lg:inline-flex h-7")}
            <button
              type="button"
              disabled={busy}
              onClick={() => void toggleEnabled()}
              className={`${ROW_BUTTON} flex-1 lg:flex-none`}
            >
              {item.enabled ? <Pause className="w-3.5 h-3.5 text-[#FFB95F]" /> : <Play className="w-3.5 h-3.5 text-[#4BE277]" />}
              {item.enabled ? "Pause" : "Resume"}
            </button>
            <button
              type="button"
              onClick={() => show(panel === "details" ? null : "details")}
              aria-expanded={panel === "details"}
              className={`${ROW_BUTTON} flex-1 lg:flex-none`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-[#4BE277]" />
              {panel === "details" ? "Hide" : "Details"}
            </button>
            {deleteButton("hidden lg:inline-flex w-7 h-7")}
          </div>
        </td>
      </tr>

      {panel && (
        <tr className="block lg:table-row bg-[#111B23]">
          <td colSpan={columns} className="block lg:table-cell border-t border-[#29313A] px-3.5 sm:px-4 py-3.5">
            {panel === "resume" ? (
              <form onSubmit={(e) => void resumeKey(e)} className="flex flex-wrap items-end gap-3 rounded-lg border border-[#29313A] bg-[#141D25] p-4">
                <div className="min-w-0 flex-1 basis-60">
                  <p className="text-sm font-semibold text-[#DAE3EE] [overflow-wrap:anywhere]">Resume {item.name}?</p>
                  <p className="mt-1 text-xs text-[#A3ACB6]">Enter a 6-digit authenticator code to allow signing again.</p>
                  {err && <p role="alert" className="mt-2 text-xs text-[#FFB4AB]">{err}</p>}
                </div>
                <label className="text-xs text-[#A3ACB6]">Authenticator code
                  <input
                    autoFocus
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000 000"
                    className="ui-code-input mt-1 block w-40"
                    required
                  />
                </label>
                <div className="flex w-full justify-end gap-2 sm:w-auto">
                  <button type="button" onClick={() => show(null)} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
                  <button type="submit" disabled={busy || code.length !== 6} className="ui-btn-primary px-3 py-2 text-xs disabled:opacity-50">
                    {busy ? "Resuming..." : "Resume key"}
                  </button>
                </div>
              </form>
            ) : panel === "delete" ? (
              <form onSubmit={(e) => void remove(e)} className="flex flex-wrap items-end gap-3 rounded-lg border border-[#FFB4AB]/25 bg-[#1A1519] p-4">
                <div className="min-w-0 flex-1 basis-60">
                  <p className="text-sm font-semibold text-[#FFDAD6] [overflow-wrap:anywhere]">Delete {item.name}?</p>
                  <p className="mt-1 text-xs text-[#FFB4AB]">
                    This Ed25519 private key is removed permanently, unless it is in a backup you downloaded.
                  </p>
                  {err && <p role="alert" className="mt-2 text-xs text-[#FFB4AB]">{err}</p>}
                </div>
                <label className="text-xs text-[#A3ACB6]">Authenticator code
                  <input
                    autoFocus
                    autoComplete="one-time-code"
                    inputMode="numeric"
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000 000"
                    className="ui-code-input mt-1 block w-40 focus:border-[#FFB4AB]"
                    required
                  />
                </label>
                <div className="flex w-full justify-end gap-2 sm:w-auto">
                  <button type="button" onClick={() => show(null)} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
                  <button type="submit" disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-2 text-xs disabled:opacity-50">
                    {busy ? "Deleting..." : "Delete key"}
                  </button>
                </div>
              </form>
            ) : panel === "edit" ? (
              <div className="space-y-3">
                {sessionNotice}
                <SigningKeyForm
                  existing={item}
                  place={item}
                  places={places}
                  checkSession={checkSession}
                  onDraft={onDraft}
                  onCancel={() => show(null)}
                  onSaved={async () => {
                    show(null);
                    await onChanged();
                  }}
                />
              </div>
            ) : (
              <div className="glass-well rounded-lg p-3.5 sm:p-4 space-y-3.5">
                {err && <p role="alert" className="text-xs text-[#FFB4AB]">{err}</p>}
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-[#A3ACB6]">Public key (Ed25519 hex)</span>
                      <CopyButton text={item.public_key_hex} className="ui-btn-secondary inline-flex items-center gap-1 px-2 py-1 text-[11px]" />
                    </div>
                    <p className="break-all rounded bg-[#060F16] px-2.5 py-2 font-mono text-xs text-[#DAE3EE]">{item.public_key_hex}</p>
                  </div>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-[#A3ACB6]">Key ID</span>
                      <CopyButton text={item.id} className="ui-btn-secondary inline-flex items-center gap-1 px-2 py-1 text-[11px]" />
                    </div>
                    <p className="break-all rounded bg-[#060F16] px-2.5 py-2 font-mono text-xs text-[#DAE3EE]">{item.id}</p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-[#A3ACB6]">
                  <span>Preset: <span className="text-[#DAE3EE]">{presetLabel(item.preset)}</span></span>
                  {isWitness && <span>{item.config.allow_legacy_v1 === false
                    ? "v2 only. Create a key with OpenFace compatibility to pair a witness."
                    : "OpenFace compatible (v1 + v2)"}</span>}
                  {isWitness && item.config.witness_id && (
                    <span>Witness ID: <span className="font-mono text-[#DAE3EE]">{item.config.witness_id}</span></span>
                  )}
                  {!isWitness && item.config.prefix && (
                    <span>Prefix: <span className="font-mono text-[#DAE3EE]">{item.config.prefix}</span></span>
                  )}
                  <span>Rate limit: <span className="font-mono text-[#DAE3EE]">{item.rate_per_minute === 0 ? "Unlimited" : `${item.rate_per_minute}/min`}</span></span>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-[#A3ACB6]">Signing endpoint</span>
                    <CopyButton text={curlExample} className="ui-btn-secondary inline-flex items-center gap-1 px-2 py-1 text-[11px]" />
                  </div>
                  <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-[#060F16] px-2.5 py-2 font-mono text-[11px] leading-relaxed text-[#DAE3EE]">
                    {curlExample}
                  </pre>
                </div>

                {isWitness && (
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#29313A] pt-3">
                    <div className="min-w-0 text-xs text-[#A3ACB6]">
                      {ofStatus ? (
                        ofStatus.error ? (
                          <span className="text-[#FFB4AB]">{ofStatus.error}</span>
                        ) : ofStatus.registered ? (
                          ofStatus.witness_id_matches === false || (ofStatus.status && ofStatus.status !== "active") ? (
                            <span className="text-[#FFB95F]">
                              Warning: registered in OpenFace as <span className="font-mono">{ofStatus.witness_id}</span>
                              {ofStatus.status ? ` (${ofStatus.status})` : ""}
                              {ofStatus.witness_id_matches === false && ofStatus.configured_witness_id
                                ? `, but this key is configured as ${ofStatus.configured_witness_id}`
                                : ""}
                              .
                            </span>
                          ) : (
                            <span className="text-[#4BE277]">
                              Registered in OpenFace as <span className="font-mono">{ofStatus.witness_id}</span>
                              {ofStatus.status ? ` (${ofStatus.status})` : ""}
                              {ofStatus.tier !== null && ofStatus.tier !== undefined ? `, tier ${ofStatus.tier}` : ""}.
                            </span>
                          )
                        ) : (
                          <span>Not listed in the OpenFace witness registry yet.</span>
                        )
                      ) : (
                        <span>Check if this public key is active in the OpenFace witness registry.</span>
                      )}
                    </div>
                    <button
                      type="button"
                      disabled={statusLoading}
                      onClick={() => void checkOpenFace()}
                      className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs whitespace-nowrap"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${statusLoading ? "animate-spin" : ""}`} />
                      {statusLoading ? "Checking..." : "Check OpenFace status"}
                    </button>
                  </div>
                )}
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
