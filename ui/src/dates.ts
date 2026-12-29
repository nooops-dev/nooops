export type UnitSystem = "intl" | "us";

export function savedUnitSystem(): UnitSystem {
  try { return localStorage.getItem("nooops-units") === "us" ? "us" : "intl"; } catch { return "intl"; }
}

export function formatDateIntl(timestampMs: number, units: UnitSystem = "intl"): string {
  const date = new Date(timestampMs);
  const dd = String(date.getDate()).padStart(2, "0");
  const mm = String(date.getMonth() + 1).padStart(2, "0");
  const yyyy = date.getFullYear();
  return units === "us" ? `${mm}/${dd}/${yyyy}` : `${dd}/${mm}/${yyyy}`;
}
