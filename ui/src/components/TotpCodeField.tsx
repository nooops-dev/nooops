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
