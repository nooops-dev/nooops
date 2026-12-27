export interface CliTheme {
  color: boolean;
  trueColor: boolean;
  green: (s: string) => string;
  amber: (s: string) => string;
  red: (s: string) => string;
  muted: (s: string) => string;
  soft: (s: string) => string;
  bright: (s: string) => string;
  bold: (s: string) => string;
  border: (s: string) => string;
  ok: string;
  warn: string;
  err: string;
  dot: string;
  wait: string;
}

export function shouldUseColor(
  stream: { isTTY?: boolean } = process.stdout,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (env.NO_COLOR && env.NO_COLOR.length > 0) return false;
  if (env.FORCE_COLOR === "0") return false;
  if (env.FORCE_COLOR === "1") return true;
  if (!stream.isTTY) return false;
  if (env.TERM === "dumb") return false;
  return true;
}

function supportsTrueColor(env: NodeJS.ProcessEnv = process.env): boolean {
  const ct = (env.COLORTERM ?? "").toLowerCase();
  if (ct === "truecolor" || ct === "24bit" || Boolean(env.WT_SESSION)) return true;
  const prog = env.TERM_PROGRAM ?? "";
  if (prog === "iTerm.app" || prog === "WezTerm" || prog === "vscode" || prog === "Ghostty") return true;
  const term = (env.TERM ?? "").toLowerCase();
  return (
    term.includes("truecolor") ||
    term.includes("direct") ||
    term.includes("256color") ||
    term.includes("kitty") ||
    term.includes("alacritty") ||
    term.includes("wezterm") ||
    term.includes("foot")
  );
}

export function createCliTheme(
  stream: { isTTY?: boolean } = process.stdout,
  env: NodeJS.ProcessEnv = process.env,
): CliTheme {
  const color = shouldUseColor(stream, env);
  if (!color) {
    const id = (s: string) => s;
    return {
      color: false,
      trueColor: false,
      green: id,
      amber: id,
      red: id,
      muted: id,
      soft: id,
      bright: id,
      bold: id,
      border: id,
      ok: "✓",
      warn: "!",
      err: "✗",
      dot: "●",
      wait: "...",
    };
  }

  const tc = supportsTrueColor(env);
  const wrap = (code: string) => (s: string) => `\x1b[${code}m${s}\x1b[0m`;
  // Exact DESIGN_SYSTEM.md palette:
  // Accent #4BE277, Warn #FFB95F, Danger #FFB4AB, Ink Primary #DAE3EE,
  // Ink Secondary #A3ACB6, Ink Muted #B5C1CF, Border Subtle #29313A/#5A626C
  const green = wrap(tc ? "38;2;75;226;119" : "92");
  const amber = wrap(tc ? "38;2;255;185;95" : "93");
  const red = wrap(tc ? "38;2;255;180;171" : "91");
  const bright = wrap(tc ? "38;2;218;227;238" : "97");
  const soft = wrap(tc ? "38;2;181;193;207" : "37");
  const muted = wrap(tc ? "38;2;163;172;182" : "90");
  const border = wrap(tc ? "38;2;90;98;108" : "90");
  const bold = wrap("1");

  return {
    color: true,
    trueColor: tc,
    green,
    amber,
    red,
    muted,
    soft,
    bright,
    bold,
    border,
    ok: green("✓"),
    warn: amber("▲"),
    err: red("✗"),
    dot: green("●"),
    wait: amber("◌"),
  };
}

export type PanelTone = "green" | "amber" | "red" | "muted";

function toneFn(theme: CliTheme, tone: PanelTone): (s: string) => string {
  switch (tone) {
    case "green":
      return theme.green;
    case "amber":
      return theme.amber;
    case "red":
      return theme.red;
    default:
      return theme.border;
  }
}

// 32x30 pixel sprite from nooops-cli-pixel-art (sprites.json):
// '.' = transparent, 'G' = #46DB75, 'D' = #061018, 'W' = #DAE3EE
const MASCOT_PIXEL_ROWS = [
  "...........GGGGGG...............",
  "........GGGGGGGGGGG.............",
  ".......GGGGGGGGGGGGGG...........",
  "......GGGGGGGGGDDD.......GGG....",
  "....GGGGGGGGGGDDGGG.....GGDG....",
  "....GDDDDDDGGGDGDDDGG..GGDDGG...",
  "...GDDDDDDDDGDDGDDDGGGGGGGDDG...",
  "..GDDDDDDDDDGDDGDDGGGGGGGGGGG...",
  "..GGGGGGGDDDDDDGGGGGGGGGGGGGG...",
  ".GGGGGGGGGDDDDDGGGGGDGGGGGDDGG..",
  ".GGGGGGGGGGDDDDGGGDDDDDGGDDDDDG.",
  "GGGGGGGGGGGDDDGGGDDDDDDDGDWWDDGG",
  "GGGGGGGGGGGDDGGDDDDDWWDDGGDDDGG.",
  "GGGDDDDDDGDDDGGGGDDDDDDGGDDGGG..",
  "GGDDDDDDDDDDDDGGGGGGGGGGGGGGG...",
  "GDDDDDDDDDDDDDDDGGGGGGGGGGGG....",
  "DDDDDGGGGDDDDDDDGGGGGGGGGGG.....",
  "DDDGGGGGGDDDDDDGGGGGGDDDDDG.....",
  ".DGGGGGGGGDDDDGGGGGGGGDDDGG.....",
  ".DGGGGGGGGDDDDGGGGGGGGDDGGGG....",
  ".GGGGGGGDDDDDGGGGGGGGGGDGGG.....",
  "..GGGGGDDDDDGGGGGGGDDDGDGGD.....",
  "..GGGGDDDDDDGGGGGGGGDDDDDDG.....",
  "...GGDDDDGGGGGGGGGDGGGDDDGGG....",
  "....GDDDGGGGGGGGGGGDGGGGGGGG....",
  "....DDDDGGDGGGGGGGGDDGGGGGGG....",
  ".....DDGGGDGGGGGGGGDDGGGGGGG....",
  "......DGGGGDGGGGGGDDDGGGGGG.....",
  "........GGGDGGGGGGGGDDGGGGG.....",
  "............DGGGGGGGGDDGGGGG....",
];

const MASCOT_RGB: Record<string, [number, number, number]> = {
  G: [70, 219, 117],
  D: [6, 16, 24],
  W: [218, 227, 238],
};

function rgbSgr(code: string, bg: boolean): string {
  const [r, g, b] = MASCOT_RGB[code]!;
  return `${bg ? 48 : 38};2;${r};${g};${b}`;
}

function renderHalfBlockMascotLines(): string[] {
  const lines: string[] = [];
  for (let y = 0; y < MASCOT_PIXEL_ROWS.length; y += 2) {
    const top = MASCOT_PIXEL_ROWS[y]!;
    const bot = MASCOT_PIXEL_ROWS[y + 1]!;
    let last = -1;
    for (let x = 0; x < top.length; x++) {
      if (top[x] !== "." || bot[x] !== ".") last = x;
    }
    let line = "";
    let prevStyle = "";
    for (let x = 0; x <= last; x++) {
      const a = top[x]!;
      const b = bot[x]!;
      let ch: string;
      let style: string;
      if (a === "." && b === ".") {
        ch = " ";
        style = "39;49";
      } else if (a === b) {
        ch = "█";
        style = `${rgbSgr(a, false)};49`;
      } else if (a === ".") {
        ch = "▄";
        style = `${rgbSgr(b, false)};49`;
      } else if (b === ".") {
        ch = "▀";
        style = `${rgbSgr(a, false)};49`;
      } else {
        ch = "▀";
        style = `${rgbSgr(a, false)};${rgbSgr(b, true)}`;
      }
      if (style !== prevStyle) {
        line += `\x1b[${style}m`;
        prevStyle = style;
      }
      line += ch;
    }
    lines.push(`${line}\x1b[0m`);
  }
  return lines;
}

function stripAnsi(s: string): string {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}

function wrapPlainText(text: string, width: number): string[] {
  if (width <= 8 || text.length <= width) return [text];
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      if (word.length <= width) {
        current = word;
      } else {
        for (let i = 0; i < word.length; i += width) {
          const slice = word.slice(i, i + width);
          if (i + width < word.length) lines.push(slice);
          else current = slice;
        }
      }
    } else if (current.length + 1 + word.length <= width) {
      current = `${current} ${word}`;
    } else {
      lines.push(current);
      if (word.length <= width) {
        current = word;
      } else {
        current = "";
        for (let i = 0; i < word.length; i += width) {
          const slice = word.slice(i, i + width);
          if (i + width < word.length) lines.push(slice);
          else current = slice;
        }
      }
    }
  }
  if (current) lines.push(current);
  return lines.length > 0 ? lines : [text];
}

/**
 * Wrap a one-sentence message to the terminal with a hanging indent. Breaks only at spaces, so a
 * URL, path or command inside the message always stays in one piece and can be copied. When the
 * output is not a terminal (piped or redirected) the text is returned unchanged.
 */
export function wrapMessage(
  text: string,
  stream: { isTTY?: boolean; columns?: number } = process.stdout,
  opts: { prefixWidth?: number; indent?: number } = {},
): string[] {
  if (!stream.isTTY) return [text];
  const columns = stream.columns ?? 100;
  const indent = opts.indent ?? 2;
  const first = Math.max(20, columns - 1 - (opts.prefixWidth ?? 0));
  const rest = Math.max(20, columns - 1 - indent);
  const lines: string[] = [];
  let current = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    const limit = lines.length === 0 ? first : rest;
    if (!current) current = word;
    else if (current.length + 1 + word.length <= limit) current = `${current} ${word}`;
    else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  if (lines.length === 0) return [text];
  return lines.map((l, i) => (i === 0 ? l : `${" ".repeat(indent)}${l}`));
}

/**
 * One help row: a name column and a description that wraps under itself. When the terminal is too
 * narrow for two columns, the description goes on its own indented lines below the name.
 */
export function formatHelpRow(
  name: string,
  desc: string,
  nameWidth: number,
  columns: number,
  paintName: (s: string) => string = (s) => s,
  paintDesc: (s: string) => string = (s) => s,
): string {
  const indent = 2 + nameWidth + 2;
  const room = columns - indent - 1;
  if (room >= 24) {
    const lines = wrapPlainText(desc, room);
    return [
      `  ${paintName(name.padEnd(nameWidth))}  ${paintDesc(lines[0]!)}`,
      ...lines.slice(1).map((l) => `${" ".repeat(indent)}${paintDesc(l)}`),
    ].join("\n");
  }
  const lines = wrapPlainText(desc, Math.max(20, columns - 7));
  return [`  ${paintName(name)}`, ...lines.map((l) => `      ${paintDesc(l)}`)].join("\n");
}

export function formatWrappedKeyValues(
  rows: Array<[string, string, ((s: string) => string)?]>,
  theme: CliTheme = createCliTheme(process.stdout),
  maxLineWidth = 76,
): string[] {
  const labelWidth = rows.reduce((max, [k]) => Math.max(max, k.length), 0) + 2;
  const valueWidth = Math.max(20, maxLineWidth - labelWidth);
  const indent = " ".repeat(labelWidth);
  const out: string[] = [];
  for (const [label, rawValue, styleFn] of rows) {
    const wrapped = wrapPlainText(rawValue, valueWidth);
    const paint = styleFn ?? ((s: string) => s);
    out.push(`${theme.muted(`${label}:`.padEnd(labelWidth))}${paint(wrapped[0]!)}`);
    for (let i = 1; i < wrapped.length; i++) {
      out.push(`${indent}${paint(wrapped[i]!)}`);
    }
  }
  return out;
}

/** Width the mascot takes in the side-by-side layout, including the gap to the text. */
export const MASCOT_SIDE_WIDTH = MASCOT_PIXEL_ROWS[0]!.length + 3;
/** Narrowest terminal that gets the side-by-side layout. */
export const HERO_MIN_COLUMNS = 88;
/**
 * Text width next to the mascot. Fixed to what fits the narrowest side-by-side terminal, with one
 * spare column, so a terminal that reports a stale, wider size cannot push text through the mascot.
 */
export const HERO_TEXT_WIDTH = HERO_MIN_COLUMNS - MASCOT_SIDE_WIDTH - 1;

export function renderMascotSideBySide(
  rightLines: string[],
  theme: CliTheme = createCliTheme(process.stdout),
  columns = process.stdout.columns ?? 100,
): string {
  if (!theme.color || !theme.trueColor) {
    return rightLines.join("\n");
  }
  const mascot = renderHalfBlockMascotLines();
  const padWidth = mascot.reduce((max, l) => Math.max(max, stripAnsi(l).length), 0);
  // Stack the text under the mascot when the widest line would not fit beside it.
  const widestRight = rightLines.reduce((max, l) => Math.max(max, stripAnsi(l).length), 0);
  if (columns < padWidth + 32 || columns < padWidth + 3 + widestRight + 1) {
    return [...mascot, "", ...rightLines].join("\n");
  }
  const emptyCol = " ".repeat(padWidth);
  const totalRows = Math.max(mascot.length, rightLines.length);
  const topOffset = Math.max(0, Math.floor((mascot.length - rightLines.length) / 2));
  const out: string[] = [];
  for (let i = 0; i < totalRows; i++) {
    const rawLeft = mascot[i] ?? "";
    const leftPad = " ".repeat(Math.max(0, padWidth - stripAnsi(rawLeft).length));
    const left = rawLeft ? `${rawLeft}${leftPad}` : emptyCol;
    const rightIdx = i - topOffset;
    const right = rightIdx >= 0 && rightIdx < rightLines.length ? rightLines[rightIdx]! : "";
    out.push(right ? `${left}   ${right}` : left);
  }
  return out.join("\n");
}

/**
 * Formats an open-right left-accent panel so URLs and long values copy cleanly
 * without right-border wrapping artifacts at any terminal width.
 */
export function formatPanel(
  title: string,
  lines: string[],
  opts?: { tone?: PanelTone; footer?: string; theme?: CliTheme },
): string {
  const theme = opts?.theme ?? createCliTheme(process.stderr);
  const paint = toneFn(theme, opts?.tone ?? "green");
  const out: string[] = [];
  out.push(`${paint("╭─")} ${title}`);
  for (const line of lines) {
    out.push(line ? `${paint("│")}  ${line}` : paint("│"));
  }
  if (opts?.footer) {
    out.push(`${paint("╰─")} ${opts.footer}`);
  } else {
    out.push(`${paint("╰")}${paint("─".repeat(28))}`);
  }
  return out.join("\n");
}

export function formatKeyValues(
  rows: Array<[string, string]>,
  theme: CliTheme = createCliTheme(process.stdout),
): string[] {
  const width = rows.reduce((max, [k]) => Math.max(max, k.length), 0);
  return rows.map(([label, val]) => `${theme.muted(`${label}:`.padEnd(width + 2))}${val}`);
}
