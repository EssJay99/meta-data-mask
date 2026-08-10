import { useState } from "react";

import { runLeakChecks, type LeakFinding } from "./lib/bridge";

type LeakGuardPanelProps = {
  enabled: boolean;
  onReport: (findings: LeakFinding[]) => void;
};

export function LeakGuardPanel({ enabled, onReport }: LeakGuardPanelProps) {
  const [findings, setFindings] = useState<LeakFinding[]>([]);
  const [busy, setBusy] = useState(false);

  async function runChecks() {
    if (!enabled) {
      return;
    }
    setBusy(true);
    try {
      const report = await runLeakChecks();
      setFindings(report.findings);
      onReport(report.findings);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="tool-panel" aria-labelledby="leak-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Network exposure</p>
          <h2 id="leak-heading">Leak Guard</h2>
        </div>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => void runChecks()}
        >
          {busy ? "Probing…" : "Run leak checks"}
        </button>
      </div>

      {findings.length === 0 ? (
        <p className="panel-empty">
          Checks stay local where possible. Public IP probes wait for our own
          endpoint so Mask never phones home to strangers.
        </p>
      ) : (
        <ul className="finding-list">
          {findings.map((finding) => (
            <li key={finding.id} className={`finding finding--${finding.severity}`}>
              <div>
                <strong>{finding.title}</strong>
                <span>{finding.severity}</span>
              </div>
              <p>{finding.detail}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
