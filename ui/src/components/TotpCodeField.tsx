export function CodeField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <input
      aria-label="6-digit authenticator code"
      autoComplete="one-time-code"
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))}
      inputMode="numeric"
      placeholder="000 000"
      className="ui-code-input w-32 py-1.5 text-xs focus:border-[#FFB95F]"
    />
  );
}

/** Asks for a code before one action. Shown under the thing it is for. */
export function CodePrompt({ label, action = "Confirm", autoFocus, code, busy, onCode, onCancel, onConfirm }: { label: string; action?: string; autoFocus?: boolean; code: string; busy: boolean; onCode: (code: string) => void; onCancel: () => void; onConfirm: () => void }) {
  return (
    <form onSubmit={(e) => { e.preventDefault(); onConfirm(); }} className="glass-well flex flex-wrap items-end justify-between gap-3 rounded-xl p-3.5">
      <label className="block text-xs text-[#FFB95F]">{label}
        <input autoFocus={autoFocus} autoComplete="one-time-code" inputMode="numeric" value={code} onChange={(e) => onCode(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000 000" className="ui-code-input mt-1 block w-40" required />
      </label>
      <div className="flex gap-2">
        <button type="button" onClick={onCancel} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
        <button type="submit" disabled={busy || code.length !== 6} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">{action}</button>
      </div>
    </form>
  );
}
