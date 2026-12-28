/**
 * A local profile: an optional nickname, from which an icon is sewn. It is kept in this computer's local storage, is
 * not an account and is sent nowhere: not to the AI assistant, not into the disclosure ledger, not into reports.
 */
import { create } from "zustand";

const KEY = "paranoia.profile";
/** Code points, not UTF-16 units: an emoji counts once. */
export const NICK_MAX = 32;

// Control characters, lone surrogates, the characters that reorder text (bidi marks, embeddings, overrides and
// isolates), line separators and invisible spaces. The joiner inside emoji (U+200D) stays.
const DROP = /[\p{Cc}\p{Cs}\u061c\u200b\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/gu;

/** A nickname as it is kept and shown: NFC, no control or bidi characters, at most NICK_MAX code points; "" for none. */
export function cleanNick(value: unknown): string {
  if (typeof value !== "string") return "";
  const text = value.slice(0, 1024).replace(DROP, "").normalize("NFC").trim();
  return Array.from(text).slice(0, NICK_MAX).join("").trim();
}

/** The stored nickname. What is stored is untrusted: anything but the expected shape gives none. */
export function readNick(): string {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(KEY) ?? "null");
    return stored && typeof stored === "object" && (stored as { v?: unknown }).v === 1 ? cleanNick((stored as { nick?: unknown }).nick) : "";
  } catch {
    return "";
  }
}

function writeNick(nick: string): void {
  try {
    if (nick) localStorage.setItem(KEY, JSON.stringify({ v: 1, nick }));
    else localStorage.removeItem(KEY);
  } catch {
    /* not persisted */
  }
}

export const useProfile = create<{ nick: string; setNick(value: string): void }>((set) => ({
  nick: readNick(),
  setNick(value) {
    const nick = cleanNick(value);
    writeNick(nick);
    set({ nick });
  },
}));
