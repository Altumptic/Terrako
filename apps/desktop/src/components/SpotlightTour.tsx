import { useEffect, useRef, useState } from "react";

import { useT, type Key } from "../i18n";
import { useStore } from "../store";
import { StitchDivider } from "../stitch/Divider";
import { useModal } from "./useModal";

const DONE_KEY = "paranoia.spotlight.done";

interface TourStep {
  title: Key;
  body: Key;
  target: string;
}

const STEPS: TourStep[] = [
  { title: "tour.s1.title", body: "tour.s1.body", target: ".side" },
  { title: "tour.s2.title", body: "tour.s2.body", target: ".stage" },
  { title: "tour.s3.title", body: "tour.s3.body", target: ".insp" },
  { title: "tour.s4.title", body: "tour.s4.body", target: ".settings-btn" },
];

interface SpotRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

function measureTarget(selector: string): SpotRect | null {
  const el = document.querySelector<HTMLElement>(selector);
  if (!el) return null;
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return null;
  const pad = 4;
  return {
    top: Math.max(2, r.top - pad),
    left: Math.max(2, r.left - pad),
    width: Math.min(window.innerWidth - 4, r.width + pad * 2),
    height: Math.min(window.innerHeight - 4, r.height + pad * 2),
  };
}

function cardStyle(rect: SpotRect | null): React.CSSProperties {
  const cardW = Math.min(380, window.innerWidth - 24);
  const cardH = 240;
  if (!rect) {
    return {
      top: "50%",
      left: "50%",
      transform: "translate(-50%, -50%)",
    };
  }
  const margin = 16;
  const rightSpace = window.innerWidth - (rect.left + rect.width);
  const leftSpace = rect.left;
  let left = Math.max(12, Math.min(window.innerWidth - cardW - 12, rect.left + (rect.width - cardW) / 2));
  let top = Math.max(12, Math.min(window.innerHeight - cardH - 12, rect.top + rect.height + margin));
  if (rect.width < window.innerWidth * 0.55) {
    if (rightSpace >= cardW + margin + 12) {
      left = rect.left + rect.width + margin;
      top = Math.max(12, Math.min(window.innerHeight - cardH - 12, rect.top + 12));
    } else if (leftSpace >= cardW + margin + 12) {
      left = rect.left - cardW - margin;
      top = Math.max(12, Math.min(window.innerHeight - cardH - 12, rect.top + 12));
    }
  } else {
    top = Math.max(12, Math.min(window.innerHeight - cardH - 12, rect.top + 72));
  }
  return { top, left };
}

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
  const [rect, setRect] = useState<SpotRect | null>(null);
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

  const current = STEPS[step] ?? STEPS[0];
  const last = step >= STEPS.length - 1;

  useEffect(() => {
    if (!tourOpen) {
      setRect(null);
      return;
    }
    const update = () => setRect(measureTarget(current.target));
    update();
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, [tourOpen, current.target]);

  useModal(ref, tourOpen);
  if (!tourOpen) return null;

  const close = () => {
    markDone();
    useStore.getState().set("tourOpen", false);
  };

  return (
    <div className="tour-veil" role="presentation" onMouseDown={close}>
      {rect ? (
        <div
          className="tour-spotlight"
          aria-hidden="true"
          style={{ top: rect.top, left: rect.left, width: rect.width, height: rect.height }}
        />
      ) : (
        <div className="tour-backdrop" aria-hidden="true" />
      )}
      <div
        ref={ref}
        className="modal tour-card"
        style={cardStyle(rect)}
        role="dialog"
        aria-modal="true"
        aria-labelledby="tour-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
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
