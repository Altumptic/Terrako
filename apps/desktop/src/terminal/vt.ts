/**
 * Lightweight zero-dependency VT100/ANSI terminal emulator for interactive PTY sessions
 * (Claude Code, Codex, OpenCode, Gemini CLI, PowerShell, cmd, bash).
 * All colours map to semantic class names styled via design tokens in app.css.
 */

export interface VtCell {
  ch: string;
  fg: number; // -1 = default, 0..7 = standard/bright semantic palette
  bold: boolean;
  dim: boolean;
  inv: boolean;
}

export interface VtSpan {
  text: string;
  cls: string;
}

const EMPTY_CELL: VtCell = { ch: " ", fg: -1, bold: false, dim: false, inv: false };
const MAX_SCROLLBACK = 400;

function makeRow(cols: number): VtCell[] {
  return Array.from({ length: cols }, () => ({ ...EMPTY_CELL }));
}

export class TerminalBuffer {
  cols: number;
  rows: number;
  private scrollback: VtCell[][] = [];
  private screen: VtCell[][];
  private savedMain: { screen: VtCell[][]; r: number; c: number } | null = null;
  cursorRow = 0;
  cursorCol = 0;
  cursorVisible = true;
  private fg = -1;
  private bold = false;
  private dim = false;
  private inv = false;
  private escBuf = "";
  private escState: "text" | "esc" | "csi" | "osc" | "osc_esc" = "text";

  constructor(cols = 96, rows = 26) {
    this.cols = Math.max(20, cols);
    this.rows = Math.max(5, rows);
    this.screen = Array.from({ length: this.rows }, () => makeRow(this.cols));
  }

  clear(): void {
    this.scrollback = [];
    this.screen = Array.from({ length: this.rows }, () => makeRow(this.cols));
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.savedMain = null;
  }

  resize(cols: number, rows: number): void {
    const nc = Math.max(20, Math.min(400, cols));
    const nr = Math.max(5, Math.min(200, rows));
    if (nc === this.cols && nr === this.rows) return;
    const next = Array.from({ length: nr }, (_, r) => {
      const old = this.screen[r];
      return Array.from({ length: nc }, (_, c) => (old && old[c] ? { ...old[c] } : { ...EMPTY_CELL }));
    });
    this.cols = nc;
    this.rows = nr;
    this.screen = next;
    this.cursorRow = Math.min(this.cursorRow, nr - 1);
    this.cursorCol = Math.min(this.cursorCol, nc - 1);
  }

  write(chunk: string): void {
    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];
      const code = chunk.charCodeAt(i);
      if (this.escState === "text") {
        if (code === 0x1b) {
          this.escState = "esc";
          this.escBuf = "";
        } else if (ch === "\r") {
          this.cursorCol = 0;
        } else if (ch === "\n") {
          this.lineFeed();
        } else if (ch === "\b") {
          if (this.cursorCol > 0) this.cursorCol--;
        } else if (ch === "\t") {
          this.cursorCol = Math.min(this.cols - 1, (Math.floor(this.cursorCol / 8) + 1) * 8);
        } else if (code >= 0x20) {
          this.putChar(ch);
        }
      } else if (this.escState === "esc") {
        if (ch === "[") {
          this.escState = "csi";
          this.escBuf = "";
        } else if (ch === "]") {
          this.escState = "osc";
          this.escBuf = "";
        } else if (ch === "(" || ch === ")") {
          i++; // skip charset designator
          this.escState = "text";
        } else {
          this.escState = "text";
        }
      } else if (this.escState === "csi") {
        if (code >= 0x40 && code <= 0x7e) {
          this.handleCsi(this.escBuf, ch);
          this.escState = "text";
          this.escBuf = "";
        } else {
          this.escBuf += ch;
          if (this.escBuf.length > 64) this.escState = "text";
        }
      } else if (this.escState === "osc") {
        if (code === 0x07) {
          this.escState = "text";
        } else if (code === 0x1b) {
          this.escState = "osc_esc";
        }
      } else if (this.escState === "osc_esc") {
        this.escState = "text";
      }
    }
  }

  private putChar(ch: string): void {
    if (this.cursorCol >= this.cols) {
      this.cursorCol = 0;
      this.lineFeed();
    }
    this.screen[this.cursorRow][this.cursorCol] = { ch, fg: this.fg, bold: this.bold, dim: this.dim, inv: this.inv };
    this.cursorCol++;
  }

  private lineFeed(): void {
    if (this.cursorRow < this.rows - 1) {
      this.cursorRow++;
    } else {
      const top = this.screen.shift()!;
      if (!this.savedMain) {
        this.scrollback.push(top);
        if (this.scrollback.length > MAX_SCROLLBACK) this.scrollback.shift();
      }
      this.screen.push(makeRow(this.cols));
    }
  }

  private handleCsi(params: string, cmd: string): void {
    const priv = params.startsWith("?");
    const clean = priv ? params.slice(1) : params;
    const nums = clean ? clean.split(";").map((s) => Number.parseInt(s, 10) || 0) : [];
    const n1 = nums[0] || 1;
    if (priv) {
      if (cmd === "h" && (nums.includes(1049) || nums.includes(47))) {
        if (!this.savedMain) {
          this.savedMain = { screen: this.screen, r: this.cursorRow, c: this.cursorCol };
          this.screen = Array.from({ length: this.rows }, () => makeRow(this.cols));
          this.cursorRow = 0;
          this.cursorCol = 0;
        }
      } else if (cmd === "l" && (nums.includes(1049) || nums.includes(47))) {
        if (this.savedMain) {
          this.screen = this.savedMain.screen;
          this.cursorRow = Math.min(this.savedMain.r, this.rows - 1);
          this.cursorCol = Math.min(this.savedMain.c, this.cols - 1);
          this.savedMain = null;
        }
      } else if ((cmd === "h" || cmd === "l") && nums.includes(25)) {
        this.cursorVisible = cmd === "h";
      }
      return;
    }
    switch (cmd) {
      case "A":
        this.cursorRow = Math.max(0, this.cursorRow - n1);
        break;
      case "B":
        this.cursorRow = Math.min(this.rows - 1, this.cursorRow + n1);
        break;
      case "C":
        this.cursorCol = Math.min(this.cols - 1, this.cursorCol + n1);
        break;
      case "D":
        this.cursorCol = Math.max(0, this.cursorCol - n1);
        break;
      case "G":
        this.cursorCol = Math.max(0, Math.min(this.cols - 1, n1 - 1));
        break;
      case "H":
      case "f": {
        const r = Math.max(1, nums[0] || 1) - 1;
        const c = Math.max(1, nums[1] || 1) - 1;
        this.cursorRow = Math.min(this.rows - 1, r);
        this.cursorCol = Math.min(this.cols - 1, c);
        break;
      }
      case "J": {
        const mode = nums[0] || 0;
        if (mode === 2 || mode === 3) {
          this.screen = Array.from({ length: this.rows }, () => makeRow(this.cols));
        } else if (mode === 0) {
          for (let c = this.cursorCol; c < this.cols; c++) this.screen[this.cursorRow][c] = { ...EMPTY_CELL };
          for (let r = this.cursorRow + 1; r < this.rows; r++) this.screen[r] = makeRow(this.cols);
        } else if (mode === 1) {
          for (let r = 0; r < this.cursorRow; r++) this.screen[r] = makeRow(this.cols);
          for (let c = 0; c <= this.cursorCol; c++) this.screen[this.cursorRow][c] = { ...EMPTY_CELL };
        }
        break;
      }
      case "K": {
        const mode = nums[0] || 0;
        if (mode === 0) {
          for (let c = this.cursorCol; c < this.cols; c++) this.screen[this.cursorRow][c] = { ...EMPTY_CELL };
        } else if (mode === 1) {
          for (let c = 0; c <= this.cursorCol; c++) this.screen[this.cursorRow][c] = { ...EMPTY_CELL };
        } else if (mode === 2) {
          this.screen[this.cursorRow] = makeRow(this.cols);
        }
        break;
      }
      case "m": {
        const codes = nums.length ? nums : [0];
        for (let i = 0; i < codes.length; i++) {
          const v = codes[i];
          if (v === 0) {
            this.fg = -1;
            this.bold = false;
            this.dim = false;
            this.inv = false;
          } else if (v === 1) this.bold = true;
          else if (v === 2) this.dim = true;
          else if (v === 7) this.inv = true;
          else if (v === 22) {
            this.bold = false;
            this.dim = false;
          } else if (v === 27) this.inv = false;
          else if (v === 39) this.fg = -1;
          else if (v >= 30 && v <= 37) this.fg = v - 30;
          else if (v >= 90 && v <= 97) this.fg = v - 90;
          else if (v === 38 && codes[i + 1] === 5) i += 2;
          else if (v === 38 && codes[i + 1] === 2) i += 4;
          else if (v === 48 && codes[i + 1] === 5) i += 2;
          else if (v === 48 && codes[i + 1] === 2) i += 4;
        }
        break;
      }
      default:
        break;
    }
  }

  /** Renders scrollback (when on main screen) + active screen into styled spans per line. */
  renderLines(): { spans: VtSpan[]; isCursorRow: boolean; cursorCol: number }[] {
    const rows = this.savedMain ? this.screen : [...this.scrollback, ...this.screen];
    const activeStart = this.savedMain ? 0 : this.scrollback.length;
    const cursorGlobalRow = activeStart + this.cursorRow;
    // Trim trailing completely blank lines below the cursor on main screen.
    let last = rows.length - 1;
    if (!this.savedMain) {
      while (last > cursorGlobalRow && rows[last].every((c) => c.ch === " " && !c.inv)) last--;
    }
    const out: { spans: VtSpan[]; isCursorRow: boolean; cursorCol: number }[] = [];
    for (let r = 0; r <= last; r++) {
      const row = rows[r];
      const isCur = r === cursorGlobalRow && this.cursorVisible;
      let end = row.length - 1;
      while (end >= 0 && row[end].ch === " " && !row[end].inv) end--;
      if (isCur && this.cursorCol > end) end = Math.min(row.length - 1, this.cursorCol);
      const spans: VtSpan[] = [];
      for (let c = 0; c <= end; c++) {
        const cell = row[c];
        const parts: string[] = [];
        if (cell.fg >= 0) parts.push(`vt-c${cell.fg}`);
        if (cell.bold) parts.push("vt-bold");
        if (cell.dim) parts.push("vt-dim");
        if (cell.inv || (isCur && c === this.cursorCol)) parts.push("vt-inv");
        const cls = parts.join(" ");
        if (spans.length > 0 && spans[spans.length - 1].cls === cls) {
          spans[spans.length - 1].text += cell.ch;
        } else {
          spans.push({ text: cell.ch, cls });
        }
      }
      out.push({ spans, isCursorRow: isCur, cursorCol: this.cursorCol });
    }
    return out;
  }

  plainText(): string {
    const rows = this.savedMain ? this.screen : [...this.scrollback, ...this.screen];
    return rows
      .map((r) => r.map((c) => c.ch).join("").trimEnd())
      .join("\n")
      .replace(/\n+$/, "");
  }
}

/** Converts a DOM KeyboardEvent inside the terminal surface into a VT100 byte string, or null if unhandled. */
export function keyToVt(e: { key: string; ctrlKey: boolean; altKey: boolean; metaKey: boolean }): string | null {
  if (e.metaKey) return null;
  if (e.ctrlKey && !e.altKey) {
    const k = e.key.toLowerCase();
    if (k.length === 1 && k >= "a" && k <= "z") {
      // Allow Ctrl+V paste and Ctrl+C copy when user has text selected (handled in component).
      return String.fromCharCode(k.charCodeAt(0) - 96);
    }
    return null;
  }
  switch (e.key) {
    case "Enter":
      return "\r";
    case "Backspace":
      return "\x7f";
    case "Tab":
      return "\t";
    case "Escape":
      return "\x1b";
    case "ArrowUp":
      return "\x1b[A";
    case "ArrowDown":
      return "\x1b[B";
    case "ArrowRight":
      return "\x1b[C";
    case "ArrowLeft":
      return "\x1b[D";
    case "Home":
      return "\x1b[H";
    case "End":
      return "\x1b[F";
    case "Delete":
      return "\x1b[3~";
    case "PageUp":
      return "\x1b[5~";
    case "PageDown":
      return "\x1b[6~";
    default:
      if (e.key.length === 1 && !e.altKey) return e.key;
      return null;
  }
}
