import { useEffect, useState } from "react";
import { api } from "../api.js";

const fields = {
  maxInput: "Estimated input limit",
  maxOutput: "Output token limit",
  inputPrice: "Input USD per million tokens",
  outputPrice: "Output USD per million tokens",
  daily: "Daily USD",
  monthly: "Monthly USD",
};
type Field = keyof typeof fields;
type Budget = {
  enabled: number;
  policy: Record<Field, number> & { models: string[] };
  day: string; month: string; daily_reserved: number; monthly_reserved: number;
  requests: number; estimated_input: number; reserved_output: number;
};
const names = Object.keys(fields) as Field[];
const scale = (field: Field) => field === "daily" || field === "monthly" ? 1e6 : 1;

export function InferenceBudget({ id }: { id: string }) {
  const path = "/api/secrets/" + encodeURIComponent(id) + "/budget";
  const [budget, setBudget] = useState<Budget | null>();
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    let active = true;
    api<Budget | null>(path).then(row => { if (active) setBudget(row); })
      .catch(() => { if (active) setMessage("Could not load budget."); });
    return () => { active = false; };
  }, [path]);

  async function save(form: HTMLFormElement) {
    const data = new FormData(form);
    const policy: Record<string, number | string[]> = Object.fromEntries(names.map(name => {
      const value = Number(data.get(name)) * scale(name);
      return [name, scale(name) === 1 ? value : Math.round(value)];
    }));
    policy.models = String(data.get("models")).split(",").map(m => m.trim());
    setSaving(true);
    setMessage("");
    try {
      await api(path, { method: "PUT", body: JSON.stringify({ policy, enabled: data.has("enabled"), totp_code: data.get("code") }) });
      setBudget(await api<Budget>(path));
      setMessage("Budget saved. Existing reservations still count.");
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Could not save budget.");
    } finally {
      setSaving(false);
    }
  }

  return <details className="mt-4 border-t border-border-subtle pt-3 text-sm">
    <summary className="cursor-pointer font-semibold">Hosted inference budget</summary>
    <p role="status">{message}</p>
    {budget !== undefined && <form className="mt-3 space-y-3" onSubmit={e => {
      e.preventDefault();
      void save(e.currentTarget);
      e.currentTarget.querySelector<HTMLInputElement>("[name=code]")!.value = "";
    }}>
      <label className="block"><input name="enabled" type="checkbox" defaultChecked={!budget || !!budget.enabled} /> Enforce budget</label>
      <p>Enabling restricts this key to text chat or messages with an explicit output limit. Use the highest rates among allowed models. Estimates reserve the full output limit, even on errors. Provider charges may differ.</p>
      {budget && <p>Reserved in UTC · {budget.day || "Today"} ${budget.daily_reserved / 1e6} · {budget.month || "This month"} ${budget.monthly_reserved / 1e6}. Lifetime · {budget.requests} requests, {budget.estimated_input} estimated input and {budget.reserved_output} reserved output tokens.</p>}
      <label className="block">Allowed model IDs, comma separated
        <input className="ui-input w-full px-3 py-2 text-sm" required name="models" defaultValue={budget?.policy.models.join(", ")} />
      </label>
      <div className="grid gap-3 sm:grid-cols-2">
        {names.map(name => <label key={name}>{fields[name]}
          <input className="ui-input w-full px-3 py-2 text-sm" type="number" name={name} required min={name.startsWith("max") ? 1 : 0.000001}
            step={name.startsWith("max") ? 1 : 0.000001} defaultValue={budget ? budget.policy[name] / scale(name) : ""} />
        </label>)}
      </div>
      <label className="block">Authenticator code
        <input className="ui-code-input" name="code" autoComplete="one-time-code" inputMode="numeric" required pattern="[0-9]{6}" />
      </label>
      <div className="flex flex-wrap justify-end gap-2 border-t border-border-subtle pt-3">
        <button className="ui-btn-primary px-4 py-2 text-xs" disabled={saving}>Save budget</button>
      </div>
    </form>}
  </details>;
}
