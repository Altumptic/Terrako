/**
 * The first-run welcome: whether it is shown and whether it moves. It is shown once, on the first start without a
 * file; Help → Show welcome again brings it back.
 */
import { create } from "zustand";

const KEY = "paranoia.welcome.seen";

/** Shown until it was closed, and never over a file that is loading or open. */
export function shouldShow(state: { seen: boolean; loading: boolean; hasSession: boolean }): boolean {
  return !state.seen && !state.loading && !state.hasSession;
}

/** The finished picture at once, without movement: the system asks for less motion, or the preference does. */
export function isStill(state: { media: boolean; attr: string | undefined }): boolean {
  return state.media || state.attr === "reduce";
}

function readSeen(): boolean {
  try {
    return localStorage.getItem(KEY) === "1";
  } catch {
    // Without storage it could not be remembered as seen: better never than every time.
    return true;
  }
}

export const useIntro = create<{ seen: boolean; close(): void; replay(): void }>((set) => ({
  seen: readSeen(),
  close() {
    try {
      localStorage.setItem(KEY, "1");
    } catch {
      /* not persisted */
    }
    try {
      const w = globalThis as { window?: { paranoia?: { markWelcomeSeen?: () => void } } };
      w.window?.paranoia?.markWelcomeSeen?.();
    } catch {
      /* browser build */
    }
    set({ seen: true });
  },
  replay: () => set({ seen: false }),
}));
