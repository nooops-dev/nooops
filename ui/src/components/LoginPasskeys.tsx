// Settings > Account and sign-in > Passkeys. Adding and removing both need a fresh 6-digit code.
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api.js";
import { formatDateIntl, type UnitSystem } from "../dates.js";
import { createLoginPasskey, loginPasskeyError, loginPasskeySupported, type NewLoginPasskey } from "../passkey.js";
import { Fingerprint } from "./icons.js";
import { Notice } from "./Notice.js";
import { SettingRow } from "./SettingsLayout.js";
import { CodeField } from "./TotpCodeField.js";

interface Passkey { id: string; name: string; created_at: number; last_used_at: number | null }

function deviceName(): string {
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return "iPhone";
  if (/iPad/.test(ua)) return "iPad";
  if (/Android/.test(ua)) return "Android phone";
  if (/Windows/.test(ua)) return "Windows computer";
  if (/Mac/.test(ua)) return "Mac";
  return "This computer";
}

export function LoginPasskeys({ open, onToggle, units }: { open: boolean; onToggle: () => void; units: UnitSystem }) {
  const [passkeys, setPasskeys] = useState<Passkey[] | null>(null);
  const [name, setName] = useState(deviceName);
  const [code, setCode] = useState("");
  const [removing, setRemoving] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  // Kept after a cancelled browser prompt, so trying again needs no new code.
  const [ready, setReady] = useState<NewLoginPasskey | null>(null);
  const supported = loginPasskeySupported();

  const load = async () => setPasskeys((await api<{ passkeys: Passkey[] }>("/api/account/passkeys")).passkeys);
  useEffect(() => { void load().catch(() => setError("Could not load your passkeys. Reload the page.")); }, []);
  useEffect(() => {
    setCode(""); setReady(null); setError("");
    if (open) { setRemoving(""); setDone(""); setName(deviceName()); }
  }, [open]);

  async function add(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true); setError("");
    let options = ready;
    try {
      if (!options) {
        options = await api<NewLoginPasskey>("/api/account/passkeys/options", { method: "POST", body: JSON.stringify({ totp_code: code }) });
        setReady(options); setCode("");
      }
      const made = await createLoginPasskey(options);
      setReady(null); // the server takes each request once
      await api("/api/account/passkeys", { method: "POST", body: JSON.stringify({ name, ...made }) });
      await load();
      onToggle();
      setDone("Passkey added. Next time, choose “Sign in with a passkey”.");
    } catch (err) {
      setError(loginPasskeyError(err, "add"));
    } finally {
      setBusy(false);
    }
  }

  async function remove(event: FormEvent, id: string) {
    event.preventDefault();
    if (busy) return;
    setBusy(true); setError("");
    try {
      await api(`/api/account/passkeys/${id}/remove`, { method: "POST", body: JSON.stringify({ totp_code: code }) });
      setRemoving("");
      setDone("Passkey removed. You can delete it from your device or password manager too.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove it");
    } finally {
      setCode(""); setBusy(false);
    }
  }

  const count = passkeys?.length ?? 0;
  return (
    <SettingRow
      title="Passkeys"
      value={passkeys && (count ? `${count} added` : <span className="text-[#A3ACB6]">None yet</span>)}
      about={supported ? "Sign in with your fingerprint, face or PIN. No password or code to type." : "This browser or address cannot use passkeys."}
      action={supported && <button type="button" aria-expanded={open} onClick={onToggle} className="ui-btn-secondary px-3 py-2 text-xs">{open ? "Cancel" : "Add"}<span className="sr-only"> passkey</span></button>}
    >
      {open && (
        <form onSubmit={(event) => void add(event)} autoComplete="off" className="glass-well space-y-3 rounded-xl p-3.5">
          {ready ? (
            <p className="text-xs text-[#A3ACB6]">Your code was accepted. Follow what your browser asks.</p>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block text-xs text-[#A3ACB6]">Name it, so you know it later
                <input value={name} onChange={(event) => setName(event.target.value)} maxLength={60} className="ui-input mt-1 w-full px-3 py-2 text-sm" required />
              </label>
              <label className="block text-xs text-[#A3ACB6]">Code from your authenticator app
                <span className="mt-1 block [&>input]:py-2 [&>input]:text-sm"><CodeField value={code} onChange={setCode} /></span>
              </label>
            </div>
          )}
          {error && <Notice tone="error" role="alert">{error}</Notice>}
          <div className="flex justify-end border-t border-[#29313A] pt-3">
            <button disabled={busy || (!ready && (code.length !== 6 || !name.trim()))} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">{busy ? "Waiting for your browser…" : ready ? "Try again" : "Add passkey"}</button>
          </div>
        </form>
      )}
      {!open && error && !removing && <Notice tone="error" role="alert">{error}</Notice>}
      {!open && done && <Notice tone="ok" role="status">{done}</Notice>}
      {count > 0 && (
        <ul aria-label="Your passkeys" className="divide-y divide-[#29313A] border-t border-[#29313A]">
          {passkeys!.map((key) => (
            <li key={key.id} className="space-y-3 py-3 last:pb-0">
              <div className="flex items-center gap-3">
                <Fingerprint aria-hidden="true" className="h-5 w-5 shrink-0 text-[#4BE277]" />
                <div className="min-w-0 flex-1">
                  <div className="text-sm text-[#DAE3EE] [overflow-wrap:anywhere]">{key.name}</div>
                  <div className="mt-0.5 text-xs tabular-nums text-[#A3ACB6]">Added {formatDateIntl(key.created_at * 1000, units)}{key.last_used_at ? `, last used ${formatDateIntl(key.last_used_at * 1000, units)}` : ", not used yet"}</div>
                </div>
                <button type="button" aria-expanded={removing === key.id} onClick={() => { if (open) onToggle(); setCode(""); setError(""); setDone(""); setRemoving(removing === key.id ? "" : key.id); }} className="ui-btn-secondary px-3 py-2 text-xs">{removing === key.id ? "Keep it" : "Remove"}<span className="sr-only"> {key.name}</span></button>
              </div>
              {removing === key.id && (
                <form onSubmit={(event) => void remove(event, key.id)} className="glass-well space-y-3 rounded-xl p-3.5">
                  <p className="text-xs text-[#A3ACB6]">It stops signing you in. Your password keeps working.</p>
                  {error && <Notice tone="error" role="alert">{error}</Notice>}
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <CodeField value={code} onChange={setCode} />
                    <button disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-2 text-xs disabled:opacity-50">Remove passkey</button>
                  </div>
                </form>
              )}
            </li>
          ))}
        </ul>
      )}
    </SettingRow>
  );
}
