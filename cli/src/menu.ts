import { emitKeypressEvents, type Key } from "node:readline";
import { createCliTheme, type CliTheme } from "./ui.js";
import { sanitizeSingleLineText } from "@nooops/shared";

export interface SelectItem {
  label: string;
  badge?: string;
  badgeTone?: "green" | "muted";
  command?: string;
  description?: string;
  submenu?: boolean;
  muted?: boolean;
  gapBefore?: boolean;
}

export interface MenuSurface {
  lines: number;
  cursorHidden: boolean;
}

export interface MenuOptions {
  env?: NodeJS.ProcessEnv;
  stderrWrite?: (text: string) => void;
  input?: NodeJS.ReadStream;
  surface?: MenuSurface;
  clearOnFinish?: boolean;
  hint?: string;
  subtitle?: string;
  columns?: number;
  rows?: number;
  isTTY?: boolean;
  allowLeftBack?: boolean;
}

export function createMenuSurface(): MenuSurface {
  return { lines: 0, cursorHidden: false };
}

export function clearMenuSurface(
  surface: MenuSurface,
  write: (text: string) => void = (text: string) => process.stderr.write(text),
  isTTY = Boolean(process.stderr.isTTY),
): void {
  if (!isTTY) {
    surface.lines = 0;
    surface.cursorHidden = false;
    return;
  }
  let buf = "";
  if (surface.lines > 0 || surface.cursorHidden) {
    buf += "\x1b[?2026h";
    if (surface.lines > 0) {
      buf += `\r\x1b[${surface.lines}A\x1b[J`;
      surface.lines = 0;
    }
    if (surface.cursorHidden) {
      buf += "\x1b[?25h";
      surface.cursorHidden = false;
    }
    buf += "\x1b[?2026l";
    write(buf);
  }
}

function normalizeItem(raw: string | SelectItem): SelectItem {
  if (typeof raw === "string") {
    return { label: sanitizeSingleLineText(raw) };
  }
  return {
    ...raw,
    label: sanitizeSingleLineText(raw.label),
    badge: raw.badge ? sanitizeSingleLineText(raw.badge) : undefined,
    command: raw.command ? sanitizeSingleLineText(raw.command) : undefined,
    description: raw.description ? sanitizeSingleLineText(raw.description) : undefined,
  };
}

function truncate(text: string, max: number): string {
  if (max <= 0) return "";
  if (text.length <= max) return text;
  if (max === 1) return "…";
  return text.slice(0, max - 1) + "…";
}

function renderRow(
  item: SelectItem,
  isSelected: boolean,
  theme: CliTheme,
  layout: {
    innerWidth: number;
    leftColWidth: number;
    cmdColWidth: number;
    separateCmdCol: boolean;
    hasRightColumn: boolean;
  },
): string {
  const rail = theme.border("│");
  const selector = isSelected ? theme.green("› ") : "  ";
  const badgeRaw = item.badge ? ` ${item.badge}` : "";
  const chevronRaw = item.submenu ? "  ›" : "";

  // Determine how much space the left column (label + badge + optional chevron) can take.
  const showDetail = layout.hasRightColumn && layout.innerWidth >= layout.leftColWidth + 18;
  const maxLeft = showDetail ? layout.leftColWidth : layout.innerWidth;
  const reservedTail = badgeRaw.length + chevronRaw.length;
  const maxLabel = Math.max(4, maxLeft - reservedTail);
  const labelText = truncate(item.label, maxLabel);
  const showBadge = Boolean(item.badge) && labelText.length + badgeRaw.length + chevronRaw.length <= maxLeft;
  const badgeText = showBadge ? badgeRaw : "";
  const showChevron = Boolean(item.submenu) && labelText.length + badgeText.length + chevronRaw.length <= maxLeft;

  const styledLabel = isSelected
    ? theme.green(theme.bold(labelText))
    : item.muted
      ? theme.muted(labelText)
      : theme.bright(labelText);

  const styledBadge = badgeText
    ? item.badgeTone === "muted"
      ? theme.muted(badgeText)
      : theme.green(badgeText)
    : "";

  let leftVisibleLen = labelText.length + badgeText.length;
  let leftPart = `${styledLabel}${styledBadge}`;

  if (showChevron) {
    if (showDetail) {
      // Align all submenu chevrons into a crisp vertical column at the right edge of leftColWidth.
      const padToChevron = Math.max(2, layout.leftColWidth - leftVisibleLen - 1);
      leftPart += " ".repeat(padToChevron) + (isSelected ? theme.green("›") : theme.muted("›"));
      leftVisibleLen += padToChevron + 1;
    } else {
      leftPart += "  " + (isSelected ? theme.green("›") : theme.muted("›"));
      leftVisibleLen += 3;
    }
  }

  if (!showDetail) {
    return `${rail}  ${selector}${leftPart}`;
  }

  const gapAfterLeft = Math.max(3, layout.leftColWidth - leftVisibleLen + 3);
  const rightBudget = layout.innerWidth - (leftVisibleLen + gapAfterLeft);
  if (rightBudget <= 6) {
    return `${rail}  ${selector}${leftPart}`;
  }

  let rightPart = "";
  if (layout.separateCmdCol && item.command) {
    const cmdText = truncate(item.command, Math.min(layout.cmdColWidth, rightBudget));
    const styledCmd = isSelected ? theme.green(cmdText) : theme.soft(cmdText);
    const descBudget = rightBudget - layout.cmdColWidth - 3;
    if (item.description && descBudget >= 16 && cmdText.length <= layout.cmdColWidth) {
      const cmdPad = " ".repeat(Math.max(3, layout.cmdColWidth - cmdText.length + 3));
      rightPart = `${styledCmd}${cmdPad}${theme.muted(truncate(item.description, descBudget))}`;
    } else {
      rightPart = styledCmd;
    }
  } else if (item.command && item.description) {
    const sep = " · ";
    if (item.command.length + sep.length + 14 <= rightBudget) {
      const descText = truncate(item.description, rightBudget - item.command.length - sep.length);
      rightPart = `${theme.green(item.command)}${theme.muted(sep + descText)}`;
    } else {
      rightPart = theme.green(truncate(item.command, rightBudget));
    }
  } else if (item.command) {
    rightPart = theme.green(truncate(item.command, rightBudget));
  } else if (item.description) {
    rightPart = theme.muted(truncate(item.description, rightBudget));
  }

  return rightPart
    ? `${rail}  ${selector}${leftPart}${" ".repeat(gapAfterLeft)}${rightPart}`
    : `${rail}  ${selector}${leftPart}`;
}

// Escape goes back one level. Ctrl+C or a closed terminal exits the whole menu.
export function selectOption(
  title: string,
  rawItems: ReadonlyArray<string | SelectItem>,
  opts: MenuOptions = {},
  initial = 0,
): Promise<number | "back" | "quit"> {
  const items = rawItems.map(normalizeItem);
  const input = opts.input ?? process.stdin;
  const write = opts.stderrWrite ?? ((text: string) => process.stderr.write(text));
  const isTTY = opts.isTTY ?? Boolean(process.stderr.isTTY);
  const theme = createCliTheme({ isTTY }, opts.env ?? process.env);
  const surface = opts.surface ?? createMenuSurface();
  const clearOnFinish = opts.clearOnFinish ?? true;
  const wasRaw = Boolean(input.isRaw);
  const wasPaused = input.isPaused();
  let selected = Math.max(0, Math.min(initial, Math.max(0, items.length - 1)));
  const cleanTitle = sanitizeSingleLineText(title);
  const cleanSubtitle = opts.subtitle ? sanitizeSingleLineText(opts.subtitle) : undefined;

  function buildFrame(): string[] {
    const columns = opts.columns ?? process.stderr.columns ?? 100;
    const rows = opts.rows ?? process.stderr.rows ?? 24;
    // Leave 1 column on the right edge so lines never soft-wrap on any terminal emulator.
    const maxLineWidth = Math.max(20, columns - 1);
    const innerWidth = Math.max(12, maxLineWidth - 5); // "│  › " = 5 visible columns

    const headerLines = cleanSubtitle ? 3 : 2; // top border + optional subtitle + blank spacer
    const footerLines = 1;
    const maxVisibleSlots = Math.max(1, rows - headerLines - footerLines - 3);
    const totalSpacers = items.reduce((n, item, idx) => n + (idx > 0 && item.gapBefore ? 1 : 0), 0);
    const needsScroll = items.length + totalSpacers > maxVisibleSlots;
    const visibleItemCount = needsScroll
      ? Math.max(1, Math.min(items.length, maxVisibleSlots - 2))
      : items.length;
    const first = needsScroll
      ? Math.max(0, Math.min(selected - Math.floor(visibleItemCount / 2), items.length - visibleItemCount))
      : 0;
    const last = first + visibleItemCount;

    const commandCount = items.filter((item) => Boolean(item.command)).length;
    const submenuCount = items.filter((item) => Boolean(item.submenu)).length;
    const separateCmdCol = commandCount >= 2 && submenuCount === 0;
    const maxCmdLen = separateCmdCol
      ? items.reduce((m, item) => Math.max(m, item.command?.length ?? 0), 0)
      : 0;
    const cmdColWidth = Math.min(maxCmdLen, Math.max(14, Math.floor(innerWidth * 0.3)));

    const maxLeftPlain = items.reduce((m, item) => {
      const len =
        item.label.length +
        (item.badge ? item.badge.length + 1 : 0) +
        (item.submenu ? 3 : 0);
      return Math.max(m, len);
    }, 0);
    const hasRightColumn = items.some((item) => Boolean(item.command || item.description));
    const leftColWidth = hasRightColumn
      ? Math.min(Math.max(maxLeftPlain, 22), Math.max(24, Math.floor(innerWidth * 0.46)))
      : innerWidth;

    const rail = theme.border("│");
    const frame: string[] = [];
    const titleBudget = Math.max(8, maxLineWidth - 3); // "╭─ " = 3 columns
    frame.push(`${theme.green("╭─")} ${theme.bold(theme.bright(truncate(cleanTitle, titleBudget)))}`);
    if (cleanSubtitle) {
      frame.push(`${rail}  ${theme.muted(truncate(cleanSubtitle, Math.max(8, maxLineWidth - 3)))}`);
    }
    frame.push(rail);

    if (needsScroll && first > 0) {
      frame.push(`${rail}    ${theme.muted(`↑ ${first} more`)}`);
    }

    for (let i = first; i < last; i++) {
      const item = items[i]!;
      if (!needsScroll && i > first && item.gapBefore) {
        frame.push(rail);
      }
      frame.push(
        renderRow(item, i === selected, theme, {
          innerWidth,
          leftColWidth,
          cmdColWidth,
          separateCmdCol,
          hasRightColumn,
        }),
      );
    }

    if (needsScroll && last < items.length) {
      frame.push(`${rail}    ${theme.muted(`↓ ${items.length - last} more`)}`);
    }

    const defaultHint =
      maxLineWidth < 46
        ? "↑↓ Move · Enter Select · Esc Back"
        : opts.allowLeftBack
          ? "↑↓ Move · Enter Select · ←/Esc Back"
          : "↑↓ Move · Enter Select · Esc Quit";
    const hintText = truncate(sanitizeSingleLineText(opts.hint ?? defaultHint), Math.max(8, maxLineWidth - 3));
    frame.push(`${theme.border("╰─")} ${theme.muted(hintText)}`);
    return frame;
  }

  function draw() {
    const frame = buildFrame();
    let buf = "";
    if (isTTY) {
      buf += "\x1b[?2026h";
      if (!surface.cursorHidden) {
        buf += "\x1b[?25l";
        surface.cursorHidden = true;
      }
      if (surface.lines > 0) {
        buf += `\r\x1b[${surface.lines}A`;
      }
      for (const line of frame) {
        buf += `${line}\x1b[K\n`;
      }
      if (frame.length < surface.lines) {
        buf += "\x1b[J";
      }
      buf += "\x1b[?2026l";
    } else {
      buf = frame.join("\n") + "\n";
    }
    surface.lines = frame.length;
    write(buf);
  }

  return new Promise((resolve, reject) => {
    function close(shouldClear: boolean) {
      input.off("keypress", onKey);
      input.off("end", quit);
      process.stderr.off("resize", draw);
      if (typeof input.setRawMode === "function") {
        input.setRawMode(wasRaw);
      }
      if (wasPaused || input === process.stdin) input.pause();
      if (shouldClear) {
        clearMenuSurface(surface, write, isTTY);
      }
    }

    function finish(value: number | "back" | "quit") {
      const shouldClear = clearOnFinish || value === "quit";
      close(shouldClear);
      resolve(value);
    }

    function quit() {
      finish("quit");
    }

    function onKey(_text: string, key: Key) {
      if (key.ctrl && (key.name === "c" || key.name === "d")) return quit();
      switch (key.name) {
        case "escape":
          return finish("back");
        case "left":
        case "backspace":
          if (opts.allowLeftBack) return finish("back");
          return;
        case "right":
          if (items[selected]?.submenu) return finish(selected);
          return;
        case "return":
        case "enter":
          return finish(selected);
        case "up":
        case "k":
          selected = (selected + items.length - 1) % items.length;
          break;
        case "down":
        case "j":
          selected = (selected + 1) % items.length;
          break;
        case "home":
          selected = 0;
          break;
        case "end":
          selected = items.length - 1;
          break;
        default:
          return;
      }
      draw();
    }

    try {
      emitKeypressEvents(input);
      if (typeof input.setRawMode === "function") {
        input.setRawMode(true);
      }
      input.on("keypress", onKey);
      input.once("end", quit);
      process.stderr.on("resize", draw);
      input.resume();
      draw();
    } catch (error) {
      close(true);
      reject(error);
    }
  });
}
