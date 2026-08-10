import { useEffect, useMemo, useRef, useState } from "react";

import {
  buildShareCheckReport,
  loadShareCompletions,
  saveShareCompletions,
  type ShareCheckSnapshot,
  type ShareItemState,
} from "./lib/shareCheck";
import { coverageLabel } from "./lib/identityCoach";

type ShareCheckPanelProps = {
  snapshot: ShareCheckSnapshot;
  onOverall: (overall: "ready" | "attention" | "unknown") => void;
  onOpenScrub: () => void;
};

export function ShareCheckPanel({
  snapshot,
  onOverall,
  onOpenScrub,
}: ShareCheckPanelProps) {
  const [completions, setCompletions] = useState(loadShareCompletions);
  const onOverallRef = useRef(onOverall);
  onOverallRef.current = onOverall;

  const report = useMemo(
    () => buildShareCheckReport(snapshot, completions),
    [snapshot, completions],
  );

  useEffect(() => {
    onOverallRef.current(report.overall);
  }, [report.overall]);

  function setItem(id: string, state: ShareItemState) {
    const next = { ...completions, [id]: state };
    saveShareCompletions(next);
    setCompletions(next);
  }

  return (
    <section className="tool-panel" aria-labelledby="share-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Before you post or send</p>
          <h2 id="share-heading">Share Check</h2>
        </div>
        <span className="local-only">
          {report.readyCount}/{report.total} ready
        </span>
      </div>

      <div className="status-chips" aria-label="Share Check status">
        <div className={`status-chip status-chip--${tone(report.overall)}`}>
          <span>Overall</span>
          <strong>{report.overall}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>File Scrub</span>
          <strong>{snapshot.fileState}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Leak Guard</span>
          <strong>{snapshot.leakState}</strong>
        </div>
        <div className="status-chip status-chip--attention">
          <span>VPN</span>
          <strong>{snapshot.vpnLikely ? "likely active" : "optional"}</strong>
        </div>
      </div>

      <p className="panel-empty">
        Work through this checklist before sharing files or links. Items marked
        Product can pull hints from shields you already ran.
      </p>

      <div className="step-actions" style={{ marginBottom: 12 }}>
        <button className="secondary-action" onClick={onOpenScrub}>
          Open File Scrub
        </button>
      </div>

      <ul className="finding-list">
        {report.items.map((item) => {
          const state = report.completions[item.id] ?? "todo";
          return (
            <li key={item.id} className={`finding finding--${tone(state)}`}>
              <div>
                <strong>{item.title}</strong>
                <span>{coverageLabel(item.coverage)}</span>
              </div>
              <p>{item.detail}</p>
              <div className="step-actions">
                <button
                  className={`chip-button ${state === "done" ? "chip-button--on" : ""}`}
                  onClick={() => setItem(item.id, "done")}
                >
                  Done
                </button>
                <button
                  className={`chip-button ${state === "blocked" ? "chip-button--on" : ""}`}
                  onClick={() => setItem(item.id, "blocked")}
                >
                  Blocked
                </button>
                <button
                  className={`chip-button ${state === "na" ? "chip-button--on" : ""}`}
                  onClick={() => setItem(item.id, "na")}
                >
                  N/A
                </button>
                <button
                  className={`chip-button ${state === "todo" ? "chip-button--on" : ""}`}
                  onClick={() => setItem(item.id, "todo")}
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

function tone(
  value: string,
): "ok" | "attention" | "unknown" {
  if (value === "ready" || value === "done" || value === "na") {
    return "ok";
  }
  if (value === "attention" || value === "blocked" || value === "todo") {
    return "attention";
  }
  return "unknown";
}
