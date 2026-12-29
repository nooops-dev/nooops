// The one dropdown of the dashboard. Never use <select>: the browser draws its list in the
// system style, which we cannot change. The list opens in the top layer, so a card,
// dialog or scroll area never cuts it off.
import { Fragment, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { Check, ChevronDown } from "./icons.js";
import type { User } from "./icons.js";

export interface DropdownOption<V extends string | number> { value: V; label: string; Icon?: typeof User; waiting?: number }
export interface DropdownGroup<V extends string | number> { title?: string; options: DropdownOption<V>[] }

interface DropdownProps<V extends string | number> {
  value: V;
  options?: DropdownOption<V>[];
  groups?: DropdownGroup<V>[];
  onChange: (value: V) => void;
  /** Pair with <label htmlFor>, or pass a label. */
  id?: string;
  label?: string;
  disabled?: boolean;
  mono?: boolean;
  className?: string;
}

const GAP = 4;
const EDGE = 8;

function Waiting({ count }: { count?: number }) {
  if (!count) return null;
  return <span className="shrink-0 rounded-md bg-[#0B141C] px-2 py-0.5 text-xs tabular-nums text-[#FFB95F]">{count}<span className="sr-only"> waiting</span></span>;
}

export function Dropdown<V extends string | number>({ value, options, groups, onChange, id, label, disabled, mono, className = "" }: DropdownProps<V>) {
  const listId = useId();
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const trigger = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const typed = useRef({ text: "", at: 0 });

  const sections: DropdownGroup<V>[] = groups ?? [{ options: options ?? [] }];
  const all = sections.flatMap((section) => section.options);
  const selected = all.findIndex((option) => option.value === value);
  const current = all[selected];
  const isOpen = open && !disabled;

  function show() {
    setActive(Math.max(0, selected));
    setOpen(true);
  }

  function choose(index: number) {
    setOpen(false);
    const next = all[index];
    if (next && next.value !== value) onChange(next.value);
  }

  useLayoutEffect(() => {
    if (!isOpen) return;
    const box = list.current;
    const button = trigger.current;
    if (!box || !button) return;
    box.showPopover?.();
    const place = () => {
      const at = button.getBoundingClientRect();
      const width = document.documentElement.clientWidth;
      const below = window.innerHeight - at.bottom - GAP - EDGE;
      const above = at.top - GAP - EDGE;
      box.style.minWidth = `${at.width}px`;
      box.style.maxWidth = `${width - EDGE * 2}px`;
      box.style.maxHeight = "none";
      const up = box.offsetHeight > below && above > below;
      box.style.maxHeight = `${Math.max(96, Math.min(360, up ? above : below))}px`;
      box.style.top = `${up ? at.top - GAP - box.offsetHeight : at.bottom + GAP}px`;
      // Line up with the outer edge of the button, and stay on the screen.
      const left = at.left + at.width / 2 > width / 2 ? at.right - box.offsetWidth : at.left;
      box.style.left = `${Math.max(EDGE, Math.min(left, width - EDGE - box.offsetWidth))}px`;
    };
    place();
    const onScroll = (event: Event) => { if (event.target !== box) place(); };
    const onDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!box.contains(target) && !button.contains(target)) setOpen(false);
    };
    window.addEventListener("resize", place);
    window.addEventListener("scroll", onScroll, true);
    document.addEventListener("pointerdown", onDown, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", onScroll, true);
      document.removeEventListener("pointerdown", onDown, true);
    };
  }, [isOpen]);

  useEffect(() => {
    if (isOpen) document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: "nearest" });
  }, [isOpen, active, listId]);

  function onKeyDown(event: KeyboardEvent) {
    if (event.ctrlKey || event.metaKey || (event.altKey && !event.key.startsWith("Arrow"))) return;
    const { key } = event;
    const last = all.length - 1;
    const now = Date.now();
    const typing = now - typed.current.at < 700 && typed.current.text !== "";
    if (key === "Tab") { setOpen(false); return; }
    if (key === "Escape") {
      if (!isOpen) return;
      setOpen(false);
    } else if (key === "Enter" || (key === " " && !typing)) {
      if (isOpen) choose(active); else show();
    } else if (["ArrowDown", "ArrowUp", "Home", "End"].includes(key)) {
      if (!isOpen) show();
      else setActive(key === "Home" ? 0 : key === "End" ? last : key === "ArrowDown" ? Math.min(last, active + 1) : Math.max(0, active - 1));
    } else if (key.length === 1) {
      const text = ((typing ? typed.current.text : "") + key).toLowerCase();
      typed.current = { text, at: now };
      if (!isOpen) show();
      const hit = all.findIndex((option) => option.label.toLowerCase().startsWith(text));
      if (hit >= 0) setActive(hit);
    } else return;
    // Keep Escape and Enter from also closing a dialog or sending a form.
    event.preventDefault();
    event.stopPropagation();
  }

  let index = -1;
  return (
    <>
      <button
        ref={trigger}
        id={id}
        type="button"
        role="combobox"
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-controls={isOpen ? listId : undefined}
        aria-activedescendant={isOpen ? `${listId}-${active}` : undefined}
        disabled={disabled}
        onClick={() => (isOpen ? setOpen(false) : show())}
        onKeyDown={onKeyDown}
        onKeyUp={(event) => { if (event.key === " ") event.preventDefault(); }}
        onBlur={() => setOpen(false)}
        className={`ui-input ui-select inline-flex max-w-full items-center justify-between gap-2 text-left disabled:opacity-50 ${mono ? "font-mono" : ""} ${className}`}
      >
        <span className="flex min-w-0 flex-1 items-center gap-2">
          {current?.Icon && <current.Icon aria-hidden="true" className="h-4 w-4 shrink-0 text-[#4BE277]" />}
          {/* Every label takes up the same cell, so the box does not change width with the choice. */}
          <span className="grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)]">
            <span className="col-start-1 row-start-1 truncate">{current?.label ?? "Choose one"}</span>
            {all.map((option) => <span key={option.value} aria-hidden="true" className="invisible col-start-1 row-start-1 h-0 truncate">{option.label}</span>)}
          </span>
          <Waiting count={current?.waiting} />
        </span>
        <ChevronDown aria-hidden="true" className={`h-4 w-4 shrink-0 text-[#A3ACB6] transition-transform ${isOpen ? "rotate-180" : ""}`} />
      </button>
      {isOpen && (
        <div
          ref={list}
          id={listId}
          popover="manual"
          role="listbox"
          aria-label={label ?? "Choices"}
          onMouseDown={(event) => event.preventDefault()}
          className="fixed inset-auto m-0 overflow-y-auto overscroll-contain rounded-lg border border-[#5A626C] bg-[#141C24] p-1.5 text-[#DAE3EE] shadow-[0_12px_28px_rgba(0,0,0,0.45)]"
        >
          {sections.map((section, at) => {
            const items = section.options.map((option) => {
              index += 1;
              const own = index;
              const isSelected = own === selected;
              return (
                <div
                  key={option.value}
                  id={`${listId}-${own}`}
                  role="option"
                  aria-selected={isSelected}
                  onPointerMove={() => { if (active !== own) setActive(own); }}
                  onClick={() => choose(own)}
                  className={`flex min-h-9 cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-sm ${mono ? "font-mono" : ""} ${own === active ? "bg-[#222B33]" : ""} ${isSelected ? `font-medium text-[#4BE277] ${own === active ? "" : "bg-[#4BE277]/15"}` : ""}`}
                >
                  {option.Icon && <option.Icon aria-hidden="true" className={`h-4 w-4 shrink-0 ${isSelected ? "" : "text-[#A3ACB6]"}`} />}
                  <span className="min-w-0 flex-1 break-words">{option.label}</span>
                  <Waiting count={option.waiting} />
                  <Check aria-hidden="true" className={`h-4 w-4 shrink-0 ${isSelected ? "" : "invisible"}`} />
                </div>
              );
            });
            if (!section.title) return <Fragment key={at}>{items}</Fragment>;
            return (
              <div key={section.title} role="group" aria-label={section.title} className={at ? "mt-1.5 border-t border-[#29313A] pt-1.5" : ""}>
                <div aria-hidden="true" className="px-2.5 py-1 text-xs text-[#A3ACB6]">{section.title}</div>
                {items}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
