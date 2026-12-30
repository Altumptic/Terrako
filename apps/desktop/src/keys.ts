/**
 * Which shortcut key was pressed, on any keyboard layout. `KeyboardEvent.key` is the character the layout types, so
 * with a Ukrainian layout the physical N key gives «т» and no shortcut matched it.
 *
 * A Latin letter, digit or ASCII sign is what the person means and is kept (Dvorak and AZERTY stay as their users
 * know them), in lower case, so Caps Lock and Shift change nothing. Any other character is read from the physical
 * key (`code`). Named keys (Escape, ArrowLeft, F5, …) and Space pass through unchanged.
 */
const SIGNS: Record<string, string> = { Semicolon: ";", Backquote: "`", Minus: "-", Equal: "=" };

export interface KeyPress {
  key: string;
  code?: string;
  shiftKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  getModifierState?: (key: "AltGraph") => boolean;
}

export function keyOf(e: KeyPress): string {
  // Chromium's autofill sends "keydown" events that have no key at all.
  const { key = "", code = "" } = e;
  if (/^[!-~]$/.test(key)) return key.toLowerCase();
  // macOS types nothing with some Option combinations ("Dead"); they are still shortcuts.
  if (key === " " || (key.length > 1 && !(key === "Dead" && e.altKey))) return key;
  // AltGr types characters of its own («ґ» on the Ukrainian layout): that is text, not Ctrl+Alt+a letter.
  if (e.getModifierState?.("AltGraph")) return key;
  if (/^Key[A-Z]$/.test(code)) return code.slice(3).toLowerCase();
  // Shift alone over a digit types a sign («№»), which is not the digit's shortcut.
  if (/^Digit[0-9]$/.test(code) && !(e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey)) return code.slice(5);
  return SIGNS[code] ?? key;
}
