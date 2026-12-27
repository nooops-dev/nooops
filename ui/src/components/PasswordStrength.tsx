import { evaluatePassword } from "@nooops/shared";
import { Check, X } from "./icons.js";

interface PasswordStrengthProps {
  password: string;
  username?: string;
}

export function PasswordStrength({ password, username = "" }: PasswordStrengthProps) {
  if (!password) return null;
  const ev = evaluatePassword(password, username);

  const barColor =
    ev.score <= 1
      ? "bg-[#FFB4AB]"
      : ev.score === 2
        ? "bg-[#FFB95F]"
        : "bg-[#4BE277]";

  const labelColor =
    ev.score <= 1
      ? "text-[#FFB4AB]"
      : ev.score === 2
        ? "text-[#FFB95F]"
        : "text-[#4BE277]";

  const items = [
    { ok: ev.checks.minLength, label: "12+ chars" },
    { ok: ev.checks.upper && ev.checks.lower, label: "Upper & lower" },
    { ok: ev.checks.number, label: "Number" },
    { ok: ev.checks.symbol, label: "Symbol" },
    { ok: ev.checks.noUsername && ev.checks.notCommon, label: "Unique" },
  ];

  return (
    <div role="status" className="mt-2 space-y-2">
      <div className="flex items-center justify-between gap-2 text-[11px]">
        <div className="grid grid-cols-4 gap-1 flex-1">
          {[1, 2, 3, 4].map((idx) => (
            <div
              key={idx}
              className={`h-1.5 rounded-full transition-colors ${
                ev.score >= idx ? barColor : "bg-[#29313A]"
              }`}
            />
          ))}
        </div>
        <span className={`font-mono font-medium shrink-0 ${labelColor}`}>{ev.label}</span>
      </div>

      <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px]">
        {items.map((item) => (
          <span
            key={item.label}
            className={`inline-flex items-center gap-1 ${
              item.ok ? "text-[#4BE277]" : "text-[#A3ACB6]"
            }`}
          >
            {item.ok ? <Check className="w-3 h-3" /> : <X className="w-3 h-3 text-[#A3ACB6]" />}
            <span className="sr-only">{item.ok ? "Met" : "Unmet"} </span>
            {item.label}
          </span>
        ))}
      </div>
    </div>
  );
}
