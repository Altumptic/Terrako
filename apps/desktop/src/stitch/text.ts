import type { Square } from "./weave";

/** The square as characters, one a stitch: what "Copy as text" gives on altumptic.com/stitch. */
export function asText(square: Square): string {
  return square.map((row) => row.map((thread) => " x+"[thread]).join("")).join("\n");
}
