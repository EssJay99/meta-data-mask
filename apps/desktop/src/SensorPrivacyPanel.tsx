import { useEffect, useRef, useState } from "react";

import {
  auditSensors,
  type SensorAuditReport,
  type SensorFinding,
} from "./lib/sensorAudit";

type SensorPrivacyPanelProps = {
  enabled: boolean;
  onStatus: (state: "protected" | "attention" | "unknown") => void;
};

export function SensorPrivacyPanel({
  enabled,
  onStatus,
}: SensorPrivacyPanelProps) {
  const [report, setReport] = useState<SensorAuditReport | null>(null);
  const [busy, setBusy] = useState(false);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    if (!enabled) {
      onStatusRef.current("unknown");
      setReport(null);
      return;
    }
    void runAudit();
  }, [enabled]);

  async function runAudit() {
    if (!enabled) {
      return;
    }
    setBusy(true);
    try {
      const next = await auditSensors();
      setReport(next);
      onStatusRef.current(next.overall);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="tool-panel" aria-labelledby="sensor-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Camera · mic · location</p>
          <h2 id="sensor-heading">Sensor Privacy</h2>
        </div>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => void runAudit()}
        >
          {busy ? "Auditing…" : "Re-audit sensors"}
        </button>
      </div>

      {!enabled ? (
        <p className="panel-empty">
          Enable Sensor Privacy to inspect browser/OS permission signals and open
          system privacy settings when available.
        </p>
      ) : null}

      {report ? (
        <>
          <p className="panel-empty">
            Platform hint: <strong>{report.platform}</strong>. Desktop OS app
            grants may differ from this WebView/browser context — use the deep
            links for the real machine settings.
          </p>
          <ul className="finding-list">
            {report.findings.map((finding) => (
              <SensorRow key={finding.id} finding={finding} />
            ))}
          </ul>
        </>
      ) : enabled ? (
        <p className="panel-empty">Running sensor audit…</p>
      ) : null}
    </section>
  );
}

function SensorRow({ finding }: { finding: SensorFinding }) {
  return (
    <li className={`finding finding--${toneFor(finding.state)}`}>
      <div>
        <strong>{finding.title}</strong>
        <span>{finding.state}</span>
      </div>
      <p>{finding.detail}</p>
      {finding.settingsUrl ? (
        <a className="text-link" href={finding.settingsUrl}>
          {finding.settingsLabel ?? "Open OS settings"}
        </a>
      ) : (
        <p className="panel-empty">
          No deep link on this platform yet — open your system privacy panel
          manually.
        </p>
      )}
    </li>
  );
}

function toneFor(
  state: SensorFinding["state"],
): "ok" | "attention" | "unknown" {
  switch (state) {
    case "denied":
    case "prompt":
      return "ok";
    case "granted":
      return "attention";
    case "unavailable":
    case "unknown":
      return "unknown";
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}
