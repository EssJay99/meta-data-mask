import { useEffect, useMemo, useRef, useState } from "react";

import {
  buildCoachReport,
  coverageLabel,
  loadCoachCompletions,
  saveCoachCompletions,
  type CoachStepState,
} from "./lib/identityCoach";

type IdentityCoachPanelProps = {
  onOverall: (overall: "protected" | "attention" | "unknown") => void;
};

export function IdentityCoachPanel({ onOverall }: IdentityCoachPanelProps) {
  const [completions, setCompletions] = useState(loadCoachCompletions);
  const onOverallRef = useRef(onOverall);
  onOverallRef.current = onOverall;

  const report = useMemo(() => buildCoachReport(completions), [completions]);

  useEffect(() => {
    onOverallRef.current(report.overall);
  }, [report.overall]);

  function setStep(id: string, state: CoachStepState) {
    const next = { ...completions, [id]: state };
    saveCoachCompletions(next);
    setCompletions(next);
  }

  return (
    <section className="tool-panel" aria-labelledby="coach-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Freedom · accounts · identity</p>
          <h2 id="coach-heading">Identity Coach</h2>
        </div>
        <span className="local-only">
          {report.doneCount}/{report.total} guided
        </span>
      </div>

      <div className="status-chips" aria-label="Identity Coach status">
        <div
          className={`status-chip status-chip--${
            report.overall === "protected"
              ? "ok"
              : report.overall === "attention"
                ? "attention"
                : "unknown"
          }`}
        >
          <span>Progress</span>
          <strong>{report.overall}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Coverage</span>
          <strong>P / C / G / E / L labeled</strong>
        </div>
      </div>

      <p className="panel-empty">
        Guided playbooks for identity hygiene. Ecosystem and Limit items are
        labeled honestly — Mask will not fake product coverage for tools it does
        not ship.
      </p>

      <ul className="finding-list">
        {report.steps.map((step) => {
          const state = report.completions[step.id] ?? "todo";
          return (
            <li
              key={step.id}
              className={`finding finding--${
                state === "done" || state === "skipped" ? "ok" : "attention"
              }`}
            >
              <div>
                <strong>{step.title}</strong>
                <span>{coverageLabel(step.coverage)}</span>
              </div>
              <p>{step.detail}</p>
              {step.ecosystemHint ? (
                <p className="panel-empty">Ecosystem: {step.ecosystemHint}</p>
              ) : null}
              <div className="step-actions">
                <button
                  className={`chip-button ${state === "done" ? "chip-button--on" : ""}`}
                  onClick={() => setStep(step.id, "done")}
                >
                  Done
                </button>
                <button
                  className={`chip-button ${state === "skipped" ? "chip-button--on" : ""}`}
                  onClick={() => setStep(step.id, "skipped")}
                >
                  Skip
                </button>
                <button
                  className={`chip-button ${state === "todo" ? "chip-button--on" : ""}`}
                  onClick={() => setStep(step.id, "todo")}
                >
                  Reset
                </button>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
