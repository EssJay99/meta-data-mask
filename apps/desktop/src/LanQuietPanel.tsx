import { useEffect, useRef, useState } from "react";

import {
  buildLanQuietReport,
  loadCompletions,
  saveCompletions,
  type LanQuietReport,
  type LanStepState,
} from "./lib/lanQuiet";

type LanQuietPanelProps = {
  enabled: boolean;
  onStatus: (state: "protected" | "attention" | "unknown") => void;
};

export function LanQuietPanel({ enabled, onStatus }: LanQuietPanelProps) {
  const [report, setReport] = useState<LanQuietReport | null>(null);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    if (!enabled) {
      onStatusRef.current("unknown");
      setReport(null);
      return;
    }
    const next = buildLanQuietReport(loadCompletions());
    setReport(next);
    onStatusRef.current(next.overall);
  }, [enabled]);

  function setStep(id: string, state: LanStepState) {
    if (!report) {
      return;
    }
    const completions = { ...report.completions, [id]: state };
    saveCompletions(completions);
    const next = buildLanQuietReport(completions);
    setReport(next);
    onStatusRef.current(next.overall);
  }

  return (
    <section className="tool-panel" aria-labelledby="lan-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Local network discovery</p>
          <h2 id="lan-heading">LAN Quiet</h2>
        </div>
        <span className="local-only">Guided · reversible · no forced kill</span>
      </div>

      {!enabled ? (
        <p className="panel-empty">
          Enable LAN Quiet to review mDNS / LLMNR / NetBIOS style exposure with
          platform playbooks. Mask will not silently break printers or shares.
        </p>
      ) : null}

      {report ? (
        <>
          <div className="status-chips" aria-label="LAN Quiet status">
            <div className={`status-chip status-chip--${chipTone(report.overall)}`}>
              <span>Overall</span>
              <strong>{report.overall}</strong>
            </div>
            <div className="status-chip status-chip--unknown">
              <span>Platform</span>
              <strong>{report.platform}</strong>
            </div>
            <div className="status-chip status-chip--attention">
              <span>System toggles</span>
              <strong>guided / pending elevation</strong>
            </div>
          </div>

          <p className="panel-empty">{report.detail}</p>

          <ul className="finding-list">
            {report.steps.map((step) => {
              const state = report.completions[step.id] ?? "todo";
              return (
                <li
                  key={step.id}
                  className={`finding finding--${chipTone(stepTone(state))}`}
                >
                  <div>
                    <strong>{step.title}</strong>
                    <span>{step.protocol.replaceAll("_", " ")}</span>
                  </div>
                  <p>{step.detail}</p>
                  <p className="panel-empty">Risk if ignored: {step.riskIfIgnored}</p>
                  {step.settingsHint ? (
                    <p className="panel-empty">Where: {step.settingsHint}</p>
                  ) : null}
                  {step.settingsUrl ? (
                    <a className="text-link" href={step.settingsUrl}>
                      Open related settings
                    </a>
                  ) : null}
                  <div className="step-actions">
                    <button
                      className={`chip-button ${state === "done" ? "chip-button--on" : ""}`}
                      disabled={!enabled}
                      onClick={() => setStep(step.id, "done")}
                    >
                      Done
                    </button>
                    <button
                      className={`chip-button ${state === "skipped" ? "chip-button--on" : ""}`}
                      disabled={!enabled}
                      onClick={() => setStep(step.id, "skipped")}
                    >
                      N/A for me
                    </button>
                    <button
                      className={`chip-button ${state === "todo" ? "chip-button--on" : ""}`}
                      disabled={!enabled}
                      onClick={() => setStep(step.id, "todo")}
                    >
                      Reset
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        </>
      ) : null}
    </section>
  );
}

function stepTone(state: LanStepState): "protected" | "attention" | "unknown" {
  switch (state) {
    case "done":
    case "skipped":
      return "protected";
    case "todo":
      return "attention";
    case "unavailable":
      return "unknown";
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

function chipTone(
  state: "protected" | "attention" | "unknown",
): "ok" | "attention" | "unknown" {
  if (state === "protected") {
    return "ok";
  }
  return state;
}
