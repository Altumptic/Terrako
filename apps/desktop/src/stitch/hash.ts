/** A SHA-256 written as 64 hex characters, as the engine reports it, back into its 32 bytes. Anything else is refused. */
export function fromHex(h: string): Uint8Array {
  if (typeof h !== "string" || !/^[0-9a-fA-F]{64}$/.test(h)) throw new Error("not a SHA-256 in hex");
  return Uint8Array.from({ length: 32 }, (_, i) => parseInt(h.slice(i * 2, i * 2 + 2), 16));
}

/** The same, or null: for hashes read back from storage, where a broken entry must not break the screen. */
export function tryHex(h: unknown): Uint8Array | null {
  try {
    return fromHex(h as string);
  } catch {
    return null;
  }
}
