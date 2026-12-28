import { useEffect, useRef, useState } from "react";

import { useT, type Key } from "../i18n";
import { useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { useModal } from "./useModal";

const DONE_KEY = "paranoia.spotlight.done";

interface TourStep {
  title: Key;
  body: Key;
}

const STEPS: TourStep[] = [
  { title: "tour.s1.title", body: "tour.s1.body" },
  { title: "tour.s2.title", body: "tour.s2.body" },
  { title: "tour.s3.title", body: "tour.s3.body" },
  { title: "tour.s4.title", body: "tour.s4.body" },
];

function isDone(): boolean {
  try {
    return localStorage.getItem(DONE_KEY) === "1";
  } catch {
    return true;
  }
}

function markDone() {
  try {
    localStorage.setItem(DONE_KEY, "1");
  } catch {
    /* ignore */
  }
}

/** One-time dimmed guided tour over the main areas of Terrako. Replayable from Help → Guided tour. */
export function SpotlightTour() {
  const t = useT();
  const info = useStore((s) => s.info);
  const tourOpen = useStore((s) => s.tourOpen);
  const [step, setStep] = useState(0);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (info && !isDone()) {
      useStore.getState().set("tourOpen", true);
    }
  }, [info]);

  useEffect(() => {
    if (!tourOpen) return;
    setStep(0);
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        markDone();
        useStore.getState().set("tourOpen", false);
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [tourOpen]);

  useModal(ref, tourOpen);
  if (!tourOpen) return null;

  const close = () => {
    markDone();
    useStore.getState().set("tourOpen", false);
  };
  const current = STEPS[step] ?? STEPS[0];
  const last = step >= STEPS.length - 1;

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal shortcuts-dialog" role="dialog" aria-modal="true" aria-labelledby="tour-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="tour-title">
          {t(current.title)}
        </h2>
        <StitchDivider kind="star" className="dialog-band" />
        <p className="muted small">{t("tour.progress", { current: step + 1, total: STEPS.length })}</p>
        <p>{t(current.body)}</p>
        <div className="modal-actions">
          <button type="button" className="btn sm" onClick={close}>
            {t("tour.skip")}
          </button>
          <div className="pref-buttons">
            {step > 0 && (
              <button type="button" className="btn sm" onClick={() => setStep((s) => Math.max(0, s - 1))}>
                {t("tour.prev")}
              </button>
            )}
            <button type="button" className="btn sm primary" onClick={() => (last ? close() : setStep((s) => s + 1))}>
              {t(last ? "tour.finish" : "tour.next")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
