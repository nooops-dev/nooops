// Notes and files in the vault: the form to add one, and their rows in the vault table.
// Opening one needs a fresh code. A note is only ever drawn as plain text, a file is only ever downloaded.
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, apiBytes } from "../api.js";
import { formatDateIntl, type UnitSystem } from "../dates.js";
import { CopyButton } from "./CopyButton.js";
import { Dropdown, type DropdownGroup } from "./Dropdown.js";
import { Check, Download, Eye, FileText, Notes, Trash2, Upload } from "./icons.js";
import { CodePrompt } from "./TotpCodeField.js";

export type ItemKind = "note" | "file";
export interface VaultItem {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  kind: ItemKind;
  name: string;
  size: number;
  version: number;
  created_at: number;
  updated_at: number;
}
export interface Place { org_id: string; repo_id: string | null; env_id: string | null }

const NOTE_MAX = 64 * 1024;
const FILE_MAX = 1_000_000;
const NAME_MAX = 100;
const OPEN_SECS = 120;
const ROW_BUTTON = "h-9 lg:h-7 px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0";

export const placeKey = (p: Place) => [p.org_id, p.repo_id ?? "", p.env_id ?? ""].join("|");
const readPlace = (key: string): Place => {
  const [org_id, repo_id, env_id] = key.split("|");
  return { org_id: org_id!, repo_id: repo_id || null, env_id: env_id || null };
};
const errorText = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);

export function itemSize(bytes: number): string {
  if (bytes < 1000) return `${bytes} B`;
  if (bytes < 999_500) return `${Math.round(bytes / 1000)} KB`;
  return "1 MB";
}

function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",")[1] ?? "");
    reader.onerror = () => reject(new Error("Could not read that file. Choose it again."));
    reader.readAsDataURL(file);
  });
}

function saveAs(name: string, bytes: Blob) {
  const url = URL.createObjectURL(bytes);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

interface FormProps {
  kind: ItemKind;
  /** Set when changing one. `text` is the opened note. */
  item?: VaultItem;
  text?: string;
  editToken?: string;
  place: Place;
  places?: DropdownGroup<string>[];
  /** False when the session ended. The form stays, with everything typed in it. */
  checkSession: () => Promise<boolean>;
  onDraft: (unsaved: boolean) => void;
  onCancel: () => void;
  onSaved: () => Promise<void>;
}

export function ItemForm({ kind, item, text, editToken, place, places, checkSession, onDraft, onCancel, onSaved }: FormProps) {
  const id = useId();
  const [name, setName] = useState(item?.name ?? "");
  const [content, setContent] = useState(text ?? "");
  const [file, setFile] = useState<File | null>(null);
  const [where, setWhere] = useState(placeKey(place));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const note = kind === "note";
  const bytes = note ? new TextEncoder().encode(content).length : 0;
  const tooLong = bytes > NOTE_MAX;
  const nameTooLong = [...name.trim()].length > NAME_MAX;
  const unsaved = item ? name !== item.name || content !== (text ?? "") || where !== placeKey(place) : Boolean(name.trim() || content || file);

  useEffect(() => {
    onDraft(unsaved);
    return () => onDraft(false);
  }, [unsaved]);

  function pick(next: File | null) {
    setErr("");
    if (!next) return;
    if (next.size > FILE_MAX) { setErr(`${next.name} is too big. A file can be up to 1 MB.`); return; }
    if (!next.size) { setErr(`${next.name} is empty. Choose another file.`); return; }
    if (!name.trim() || name === file?.name) setName(next.name);
    setFile(next);
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr("");
    try {
      if (!(await checkSession())) return;
      if (item) {
        await api(`/api/items/${encodeURIComponent(item.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ name, ...readPlace(where), ...(note && content !== text ? { content, edit_token: editToken } : {}) }),
        });
      } else {
        await api("/api/items", { method: "POST", body: JSON.stringify({ ...place, kind, name, content: note ? content : await readFile(file!) }) });
      }
      await onSaved();
    } catch (ex) {
      setErr(errorText(ex, "Could not save it"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="space-y-3">
      {!note && !item && (
        <div className="space-y-1">
          <span className="block text-xs text-[#A3ACB6]">File</span>
          <div className="flex flex-wrap items-center gap-2.5">
            <label htmlFor={`${id}-file`} className="ui-btn-secondary inline-flex cursor-pointer items-center gap-1.5 px-3 py-2 text-xs">
              <Upload className="h-3.5 w-3.5" /> {file ? "Change file" : "Choose a file"}
            </label>
            <input id={`${id}-file`} type="file" className="peer sr-only" onChange={(e) => { const picked = e.target.files?.[0] ?? null; e.currentTarget.value = ""; pick(picked); }} />
            <span className="flex min-w-0 items-center gap-2 text-xs text-[#A3ACB6]">
              {file ? <><Check className="h-3.5 w-3.5 shrink-0 text-[#4BE277]" /><span className="min-w-0 break-all font-mono text-[#DAE3EE]">{file.name}</span><span className="shrink-0">{itemSize(file.size)}</span></> : "Up to 1 MB"}
            </span>
          </div>
        </div>
      )}
      <div>
        <label htmlFor={`${id}-name`} className="mb-1 block text-xs text-[#A3ACB6]">Name</label>
        <input id={`${id}-name`} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" placeholder={note ? "e.g. Router recovery codes" : "e.g. signing-key.asc"} className="ui-input w-full px-3 py-2 text-sm" required />
        {nameTooLong && <p role="alert" className="mt-1 text-xs text-[#FFB4AB]">Keep the name under {NAME_MAX} characters.</p>}
      </div>
      {note && (
        <div>
          <label htmlFor={`${id}-text`} className="mb-1 block text-xs text-[#A3ACB6]">Note</label>
          <textarea id={`${id}-text`} rows={8} value={content} onChange={(e) => setContent(e.target.value)} spellCheck={false} autoComplete="off" placeholder="Write or paste your note here" className="ui-input block w-full resize-y px-3 py-2 font-mono text-sm leading-relaxed" required />
          {tooLong && <p role="alert" className="mt-1 text-xs text-[#FFB4AB]">This note is {Math.ceil(bytes / 1024)} KB. A note can hold up to 64 KB of text.</p>}
        </div>
      )}
      {item && places && (
        <div>
          <label htmlFor={`${id}-place`} className="mb-1 block text-xs text-[#A3ACB6]">Kept in</label>
          <Dropdown id={`${id}-place`} value={where} groups={places} onChange={setWhere} className="w-full px-3 py-2 text-sm sm:w-80" />
        </div>
      )}
      {!item && <p className="max-w-[44rem] text-xs text-[#A3ACB6]">Your AI tools and devices never see notes or files. Opening one asks for your 6-digit code.</p>}
      {err && <p role="alert" className="text-sm text-[#FFB4AB]">{err}</p>}
      <div className="flex flex-wrap justify-end gap-2 border-t border-[#29313A] pt-3">
        <button type="button" disabled={busy} onClick={onCancel} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
        <button type="submit" disabled={busy || !place.org_id || !name.trim() || nameTooLong || (note ? !content || tooLong : !item && !file) || Boolean(item && !unsaved)} className="ui-btn-primary px-4 py-2 text-xs disabled:opacity-50">
          {busy ? "Saving…" : item ? "Save changes" : "Save encrypted"}
        </button>
      </div>
    </form>
  );
}

interface RowProps {
  item: VaultItem;
  where: string;
  showWhere: boolean;
  /** The help panel is open, so there is less room. */
  tight: boolean;
  columns: number;
  units: UnitSystem;
  places: DropdownGroup<string>[];
  sessionNotice: ReactNode;
  checkSession: () => Promise<boolean>;
  onDraft: (unsaved: boolean) => void;
  onOpened: () => void;
  onChanged: () => Promise<void>;
}

export function ItemRow({ item, where, showWhere, tight, columns, units, places, sessionNotice, checkSession, onDraft, onOpened, onChanged }: RowProps) {
  const [panel, setPanel] = useState<"open" | "edit" | "delete" | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [note, setNote] = useState<{ content: string; edit_token: string } | null>(null);
  const [left, setLeft] = useState(0);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const isNote = item.kind === "note";
  const verb = isNote ? "Open" : "Download";
  const Icon = isNote ? Notes : FileText;
  const facts = `${isNote ? "Note" : "File"}, ${itemSize(item.size)}`;
  const changed = item.updated_at > item.created_at;

  function show(next: typeof panel) {
    setPanel(next);
    setCode("");
    setErr("");
    // Going from the open note to its editor needs no second code.
    if (next !== "edit") setNote(null);
  }

  const viewing = panel === "open" && note !== null;
  useEffect(() => {
    if (!viewing) return;
    const end = Date.now() + OPEN_SECS * 1000;
    const tick = () => {
      const secs = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      if (secs) setLeft(secs); else show(null);
    };
    tick();
    const timer = window.setInterval(tick, 250);
    return () => window.clearInterval(timer);
  }, [viewing]);

  async function open() {
    if (busy) return;
    setBusy(true);
    setErr("");
    const path = `/api/items/${encodeURIComponent(item.id)}/open`;
    const init = { method: "POST", body: JSON.stringify({ totp_code: code }) };
    try {
      if (isNote) {
        const opened = await api<{ content: string; edit_token: string }>(path, init);
        if (!alive.current) return;
        onOpened();
        setNote(opened);
        setCode("");
      } else {
        const bytes = await apiBytes(path, init);
        if (!alive.current) return;
        saveAs(item.name, bytes);
        show(null);
      }
    } catch (ex) {
      setErr(errorText(ex, `Could not ${verb.toLowerCase()} it`));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  async function remove(e: FormEvent) {
    e.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setErr("");
    try {
      await api(`/api/items/${encodeURIComponent(item.id)}`, { method: "DELETE", body: JSON.stringify({ totp_code: code }) });
      await onChanged();
    } catch (ex) {
      setErr(errorText(ex, "Could not delete it"));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const editButton = (className: string) => (
    <button type="button" onClick={() => show(panel === "edit" ? null : "edit")} aria-expanded={panel === "edit"} aria-label={`${panel === "edit" ? "Editing" : "Edit"} ${item.name}`} className={`${className} px-2.5 rounded-lg bg-[#222B33] border border-[#29313A] hover:bg-[#313A43] text-xs items-center whitespace-nowrap shrink-0`}>{panel === "edit" ? "Editing" : "Edit"}</button>
  );
  const deleteButton = (className: string) => (
    <button type="button" onClick={() => show(panel === "delete" ? null : "delete")} aria-expanded={panel === "delete"} aria-label={`Delete ${item.name}`} title="Delete" className={`${className} rounded-lg bg-[#182028] border border-[#29313A] text-[#A3ACB6] hover:bg-[#93000A] hover:border-[#FFB4AB] hover:text-[#FFDAD6] items-center justify-center shrink-0`}><Trash2 className="w-3.5 h-3.5" /></button>
  );
  const askCode = panel === "open" || (panel === "edit" && isNote);

  return (
    <>
      <tr className="block lg:table-row p-3 lg:p-0 space-y-2 lg:space-y-0 transition-[background-color] duration-100 hover:bg-[#222B33]/70">
        <td className="block lg:table-cell lg:px-4 lg:py-3.5">
          <div className="flex items-center gap-2.5 lg:gap-3 min-w-0">
            <div className="w-8 h-8 rounded flex items-center justify-center shrink-0 border bg-[#182028] border-[#29313A] text-[#A3ACB6]"><Icon aria-hidden="true" className="w-5 h-5" /></div>
            <div className="flex flex-col min-w-0 flex-1">
              <span className="text-sm font-semibold text-[#DAE3EE] truncate" title={item.name}>{item.name}</span>
              {showWhere && <span className={`text-xs text-[#A3ACB6] truncate ${tight ? "2xl:hidden" : "xl:hidden"}`}>{where}</span>}
              <span className="mt-1 text-[11px] text-[#A3ACB6] tabular-nums"><span className={tight ? "2xl:hidden" : "lg:hidden"}>{facts} · </span>{changed ? "Changed" : "Added"} {formatDateIntl((changed ? item.updated_at : item.created_at) * 1000, units)}</span>
            </div>
            <div className="flex lg:hidden items-center gap-1.5 shrink-0">{editButton("inline-flex h-8")}{deleteButton("inline-flex w-8 h-8")}</div>
          </div>
        </td>
        {showWhere && <td className={`${tight ? "hidden 2xl:table-cell" : "hidden xl:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] max-w-[180px] truncate`}>{where}</td>}
        <td className={`${tight ? "hidden 2xl:table-cell" : "hidden lg:table-cell"} lg:px-4 lg:py-3.5 font-mono text-xs text-[#A3ACB6] tabular-nums whitespace-nowrap`}>{facts}</td>
        <td className="block lg:table-cell lg:px-4 lg:py-3.5 whitespace-nowrap">
          <div className="flex items-center lg:justify-end gap-2 lg:gap-1.5">
            {editButton("hidden lg:inline-flex h-7")}
            <button type="button" onClick={() => show(panel === "open" ? null : "open")} aria-expanded={panel === "open"} aria-label={`${panel === "open" && note ? "Hide" : verb} ${item.name}`} className={`${ROW_BUTTON} flex-1 lg:flex-none`}>
              {isNote ? <Eye className="w-3.5 h-3.5 text-[#FFB95F]" /> : <Download className="w-3.5 h-3.5 text-[#FFB95F]" />} {panel === "open" && note ? "Hide" : verb}
            </button>
            {deleteButton("hidden lg:inline-flex w-7 h-7")}
          </div>
        </td>
      </tr>
      {panel && (
        <tr className="block lg:table-row bg-[#111B23]">
          <td colSpan={columns} className="block lg:table-cell border-t border-[#29313A] px-3.5 sm:px-4 py-3.5">
            {panel === "delete" ? (
              <form onSubmit={(e) => void remove(e)} className="flex flex-wrap items-end gap-3 rounded-lg border border-[#FFB4AB]/25 bg-[#1A1519] p-4">
                <div className="min-w-0 flex-1 basis-60">
                  <p className="text-sm font-semibold text-[#FFDAD6] [overflow-wrap:anywhere]">Delete {item.name}?</p>
                  <p className="mt-1 text-xs text-[#FFB4AB]">This {item.kind} is gone for good, unless it is in a backup you downloaded.</p>
                  {err && <p role="alert" className="mt-2 text-xs text-[#FFB4AB]">{err}</p>}
                </div>
                <label className="text-xs text-[#A3ACB6]">Authenticator code
                  <input autoFocus autoComplete="one-time-code" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="000 000" className="ui-code-input mt-1 block w-40 focus:border-[#FFB4AB]" required />
                </label>
                <div className="flex w-full justify-end gap-2 sm:w-auto">
                  <button type="button" onClick={() => show(null)} className="ui-btn-secondary px-3 py-2 text-xs">Cancel</button>
                  <button type="submit" disabled={busy || code.length !== 6} className="ui-btn-danger px-3 py-2 text-xs disabled:opacity-50">{busy ? "Deleting…" : `Delete ${item.kind}`}</button>
                </div>
              </form>
            ) : askCode && !note ? (
              <div className="space-y-2">
                <CodePrompt autoFocus label={`Enter your 6-digit code to ${panel === "edit" ? "edit" : verb.toLowerCase()} this ${item.kind}`} action={panel === "edit" ? "Continue" : verb} code={code} busy={busy} onCode={setCode} onCancel={() => show(null)} onConfirm={() => void open()} />
                {err && <p role="alert" className="text-xs text-[#FFB4AB]">{err}</p>}
              </div>
            ) : panel === "open" ? (
              <div className="space-y-2.5">
                <pre tabIndex={0} aria-label={item.name} className="max-h-[28rem] overflow-y-auto whitespace-pre-wrap rounded-lg bg-[#060F16] px-3.5 py-3 font-mono text-sm leading-relaxed text-[#DAE3EE] [overflow-wrap:anywhere]">{note?.content}</pre>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span role="timer" className="text-xs tabular-nums text-[#A3ACB6]">Hides again in {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span>
                  <div className="flex gap-2">
                    <button type="button" onClick={() => show("edit")} className="ui-btn-secondary px-3 py-1.5 text-xs">Edit</button>
                    <CopyButton text={note?.content ?? ""} sensitive className="ui-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs whitespace-nowrap" />
                    <button type="button" onClick={() => show(null)} className="ui-btn-secondary px-3 py-1.5 text-xs">Hide</button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                {sessionNotice}
                <ItemForm kind={item.kind} item={item} text={note?.content} editToken={note?.edit_token} place={item} places={places} checkSession={checkSession} onDraft={onDraft} onCancel={() => show(null)} onSaved={async () => { show(null); await onChanged(); }} />
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
