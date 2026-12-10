"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { motion } from "framer-motion";

const PENDING_TUTORIAL_EMAIL_KEY = "sentinel_pending_tutorial_email";

interface TutorialStep {
  target: string;
  title: string;
  description: string;
}

const TUTORIAL_STEPS: TutorialStep[] = [
  {
    target: '[data-tour="nav-links"]',
    title: "Top Menu",
    description:
      "Use these buttons to move between pages: Overview (home summary), Alerts (full list of alerts), Investigations (grouped cases), Reports (activity history), and Settings (privacy & system health).",
  },
  {
    target: '[data-tour="add-alert-btn"]',
    title: "+ Add Alert Button",
    description:
      "Click this button whenever you want to add a new security alert manually or test Sentinel using built-in sample alerts.",
  },
  {
    target: '[data-tour="view-alerts-btn"]',
    title: "View All Alerts Button",
    description:
      "Click here to open the full list of all security alerts, where you can search by device name, IP address, or user, and filter by severity.",
  },
  {
    target: '[data-tour="metric-cards"]',
    title: "Summary Numbers",
    description:
      "These three boxes show how many total alerts are saved, how many investigation cases are open, and how many alerts are still waiting for a person to check them.",
  },
  {
    target: '[data-tour="recent-investigations"]',
    title: "Recent Investigations",
    description:
      "Shows your latest open security cases. Click 'All Investigations →' in the top-right corner of this box to view every case.",
  },
  {
    target: '[data-tour="recent-alerts"]',
    title: "Recent Alerts",
    description:
      "Shows the newest alerts received by Sentinel. Click any alert row to inspect its details, or click 'All Alerts →' to view the full list.",
  },
  {
    target: '[data-tour="safety-rules"]',
    title: "Sentinel Safety Rules",
    description:
      "A quick reminder of Sentinel's core safety rules: original alerts cannot be changed, alerts are never closed automatically, email access stays off unless allowed, and every action is logged.",
  },
];

interface HighlightRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

export function TutorialGuide() {
  const router = useRouter();
  const pathname = usePathname();

  const [mode, setMode] = useState<"idle" | "prompt" | "active">("idle");
  const [stepIndex, setStepIndex] = useState(0);
  const [rect, setRect] = useState<HighlightRect | null>(null);
  const [cardSize, setCardSize] = useState({ width: 380, height: 210 });

  const cardRef = useRef<HTMLDivElement | null>(null);

  // Show the tutorial prompt automatically ONLY right after first-time registration + verification
  useEffect(() => {
    try {
      const pendingEmail = localStorage.getItem(PENDING_TUTORIAL_EMAIL_KEY);
      const rawUser = localStorage.getItem("sentinel_user");
      if (pendingEmail && rawUser) {
        const parsedUser = JSON.parse(rawUser);
        if (
          parsedUser?.email &&
          parsedUser.email.toLowerCase() === pendingEmail.toLowerCase()
        ) {
          localStorage.removeItem(PENDING_TUTORIAL_EMAIL_KEY);
          setMode("prompt");
        }
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  // Clicking the top-right TUTORIAL button opens the "Do you want a tutorial?" prompt
  useEffect(() => {
    const handleOpenPrompt = () => {
      setStepIndex(0);
      setRect(null);
      setMode("prompt");
    };
    window.addEventListener("sentinel:start-tutorial", handleOpenPrompt);
    return () =>
      window.removeEventListener("sentinel:start-tutorial", handleOpenPrompt);
  }, []);

  const measureTarget = useCallback(() => {
    if (mode !== "active") return;
    const step = TUTORIAL_STEPS[stepIndex];
    if (!step) return;

    const el = document.querySelector(step.target);
    if (!el) {
      setRect(null);
      return;
    }

    const r = el.getBoundingClientRect();
    setRect({
      top: r.top,
      left: r.left,
      width: r.width,
      height: r.height,
    });
  }, [mode, stepIndex]);

  // Scroll target into view and keep highlight synced on resize/scroll
  useEffect(() => {
    if (mode !== "active") {
      setRect(null);
      return;
    }

    const step = TUTORIAL_STEPS[stepIndex];
    if (!step) return;

    let attempts = 0;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let settleTimer1: ReturnType<typeof setTimeout> | null = null;
    let settleTimer2: ReturnType<typeof setTimeout> | null = null;

    const locateAndScroll = () => {
      const el = document.querySelector(step.target);
      if (el) {
        if (pollTimer) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        measureTarget();
        settleTimer1 = setTimeout(measureTarget, 180);
        settleTimer2 = setTimeout(measureTarget, 420);
        return true;
      }
      return false;
    };

    if (!locateAndScroll()) {
      pollTimer = setInterval(() => {
        attempts += 1;
        if (locateAndScroll() || attempts > 25) {
          if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
          }
        }
      }, 100);
    }

    window.addEventListener("resize", measureTarget);
    window.addEventListener("scroll", measureTarget, true);

    return () => {
      if (pollTimer) clearInterval(pollTimer);
      if (settleTimer1) clearTimeout(settleTimer1);
      if (settleTimer2) clearTimeout(settleTimer2);
      window.removeEventListener("resize", measureTarget);
      window.removeEventListener("scroll", measureTarget, true);
    };
  }, [mode, stepIndex, pathname, measureTarget]);

  // Measure explanation card dimensions once rendered
  useEffect(() => {
    if (mode === "active" && cardRef.current) {
      const r = cardRef.current.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) {
        setCardSize({ width: r.width, height: r.height });
      }
    }
  }, [mode, stepIndex]);

  const finishTutorial = () => {
    setMode("idle");
    setRect(null);
    setStepIndex(0);
  };

  const handleAcceptPrompt = () => {
    setStepIndex(0);
    if (pathname !== "/") {
      router.push("/");
    }
    setMode("active");
  };

  const handleNextStep = () => {
    if (stepIndex < TUTORIAL_STEPS.length - 1) {
      setStepIndex((prev) => prev + 1);
    } else {
      finishTutorial();
    }
  };

  // 1. Initial Ask Modal ("Do you want a tutorial?")
  if (mode === "prompt") {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4">
        <motion.div
          initial={{ opacity: 0, scale: 0.96, y: 12 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          transition={{ type: "spring", stiffness: 360, damping: 28 }}
          role="dialog"
          aria-modal="true"
          aria-labelledby="tutorial-prompt-title"
          className="w-full max-w-md rounded-2xl border border-[#CFC8BC] bg-white p-6 text-[#141519] shadow-xl"
        >
          <div className="text-xs font-medium text-[#2C5E8A]">
            Welcome to Sentinel
          </div>
          <h2
            id="tutorial-prompt-title"
            className="mt-1.5 font-display text-xl font-semibold tracking-tight text-[#141519]"
          >
            Do you want a tutorial?
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-[#52555E]">
            We can walk you through each button and section step by step so
            everything is easy to understand.
          </p>

          <div className="mt-6 flex items-center justify-end space-x-3">
            <button
              type="button"
              onClick={finishTutorial}
              className="rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-5 py-2 text-xs font-medium text-[#52555E] hover:bg-[#F3F0EA] hover:text-[#141519]"
            >
              No
            </button>
            <button
              type="button"
              onClick={handleAcceptPrompt}
              className="rounded-lg bg-[#141519] px-5 py-2 text-xs font-medium text-[#FAF8F5] hover:bg-[#2C5E8A]"
            >
              Yes
            </button>
          </div>
        </motion.div>
      </div>
    );
  }

  // 2. Active Spotlight & Explanation Box
  if (mode !== "active") return null;

  const currentStep = TUTORIAL_STEPS[stepIndex];
  const isLastStep = stepIndex === TUTORIAL_STEPS.length - 1;
  const padding = 6;

  // Compute safe viewport position for the explanation card
  let cardTop = 96;
  let cardLeft = 24;

  if (typeof window !== "undefined") {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const cw = Math.min(cardSize.width || 380, vw - 32);
    const ch = cardSize.height || 210;

    if (rect) {
      const spaceBelow = vh - (rect.top + rect.height + padding + 16);
      const spaceAbove = rect.top - padding - 16;
      const spaceRight = vw - (rect.left + rect.width + padding + 16);
      const spaceLeft = rect.left - padding - 16;

      if (spaceBelow >= ch) {
        cardTop = rect.top + rect.height + padding + 16;
        cardLeft = Math.max(16, Math.min(rect.left, vw - cw - 16));
      } else if (spaceAbove >= ch) {
        cardTop = rect.top - padding - 16 - ch;
        cardLeft = Math.max(16, Math.min(rect.left, vw - cw - 16));
      } else if (spaceRight >= cw) {
        cardLeft = rect.left + rect.width + padding + 16;
        cardTop = Math.max(16, Math.min(rect.top, vh - ch - 16));
      } else if (spaceLeft >= cw) {
        cardLeft = rect.left - padding - 16 - cw;
        cardTop = Math.max(16, Math.min(rect.top, vh - ch - 16));
      } else {
        cardTop = Math.max(16, vh - ch - 16);
        cardLeft = Math.max(16, vw - cw - 16);
      }
    } else {
      cardTop = Math.max(16, vh / 2 - ch / 2);
      cardLeft = Math.max(16, vw / 2 - cw / 2);
    }
  }

  return (
    <div className="fixed inset-0 z-40 overflow-hidden">
      {/* Click shield so background buttons cannot be clicked accidentally */}
      <div className="fixed inset-0 z-40 bg-transparent" />

      {/* Highlight cutout frame with darkened backdrop outside */}
      {rect ? (
        <div
          aria-hidden="true"
          style={{
            position: "fixed",
            top: `${rect.top - padding}px`,
            left: `${rect.left - padding}px`,
            width: `${rect.width + padding * 2}px`,
            height: `${rect.height + padding * 2}px`,
            borderRadius: "10px",
            boxShadow: "0 0 0 9999px rgba(20, 21, 25, 0.72)",
            border: "2px solid #2C5E8A",
            pointerEvents: "none",
            zIndex: 45,
          }}
        />
      ) : (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-45 bg-[#141519]/70 pointer-events-none"
        />
      )}

      {/* Explanation Box */}
      <motion.div
        key={stepIndex}
        ref={cardRef}
        initial={{ opacity: 0, y: 8, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ type: "spring", stiffness: 360, damping: 28 }}
        role="dialog"
        aria-modal="true"
        aria-labelledby="tutorial-step-title"
        style={{
          position: "fixed",
          top: `${cardTop}px`,
          left: `${cardLeft}px`,
          zIndex: 50,
        }}
        className="w-[380px] max-w-[calc(100vw-32px)] rounded-2xl border border-[#CFC8BC] bg-white p-5 text-[#141519] shadow-xl"
      >
        <div className="flex items-center justify-between text-xs text-[#7B7E88]">
          <span className="font-medium text-[#2C5E8A]">
            Step {stepIndex + 1} of {TUTORIAL_STEPS.length}
          </span>
          <button
            type="button"
            onClick={finishTutorial}
            className="text-[#7B7E88] hover:text-[#141519]"
          >
            Exit
          </button>
        </div>

        <h3
          id="tutorial-step-title"
          className="mt-2 font-display text-base font-semibold tracking-tight text-[#141519]"
        >
          {currentStep.title}
        </h3>

        <p className="mt-2 text-sm leading-relaxed text-[#52555E]">
          {currentStep.description}
        </p>

        <div className="mt-5 flex items-center justify-end">
          <button
            type="button"
            onClick={handleNextStep}
            className="rounded-lg bg-[#141519] px-4 py-2 text-xs font-medium text-[#FAF8F5] hover:bg-[#2C5E8A]"
          >
            {isLastStep ? "End tutorial" : "I understood, next"}
          </button>
        </div>
      </motion.div>
    </div>
  );
}
