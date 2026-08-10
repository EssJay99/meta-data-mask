import { useEffect, useRef, useState } from "react";

import {
  companionShieldState,
  loadCompanionStatus,
  markCompanionInstalled,
  markCompanionMissing,
  type CompanionStatus,
} from "./lib/companionStatus";
import { getNativeCompanionStatus } from "./lib/bridge";

type CompanionStatusPanelProps = {
  onStatus: (state: "protected" | "attention" | "unknown") => void;
};

export function CompanionStatusPanel({ onStatus }: CompanionStatusPanelProps) {
  const [status, setStatus] = useState<CompanionStatus>(() => loadCompanionStatus());
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    onStatusRef.current(companionShieldState(status));
  }, [status]);

  useEffect(() => {
    let cancelled = false;
    async function detect() {
      const native = await getNativeCompanionStatus();
      if (!native || cancelled) {
        return;
      }
      if (native.state === "installed") {
        setStatus({
          state: "installed",
          version: native.version ?? undefined,
          updatedAt: native.updatedAt ?? undefined,
          detail: native.detail,
        });
      } else if (native.state === "stale") {
        setStatus({
          state: "pending_bridge",
          version: native.version ?? undefined,
          updatedAt: native.updatedAt ?? undefined,
          detail: native.detail,
        });
      } else if (native.state === "missing") {
        setStatus((current) =>
          current.state === "installed"
            ? current
            : {
                state: "missing",
                detail: native.detail,
              },
        );
      }
    }
    void detect();
    const interval = window.setInterval(() => void detect(), 15_000);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, []);

  return (
    <section className="tool-panel" aria-labelledby="companion-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Browser companion</p>
          <h2 id="companion-heading">Extension bridge</h2>
        </div>
        <span className="local-only">MV3 · auto-detect via native messaging</span>
      </div>

      <div className="status-chips" aria-label="Companion status">
        <div
          className={`status-chip status-chip--${
            status.state === "installed"
              ? "ok"
              : status.state === "pending_bridge"
                ? "attention"
                : "unknown"
          }`}
        >
          <span>State</span>
          <strong>{status.state.replaceAll("_", " ")}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Version</span>
          <strong>{status.version ?? "—"}</strong>
        </div>
      </div>

      <p className="panel-empty">{status.detail}</p>
      <p className="panel-empty">
        Pack with{" "}
        <code>npm run pack:chromium --workspace @metadata-mask/browser-companion</code>
        {" "}then load <code>apps/browser-companion/dist/chromium</code> unpacked.
      </p>

      <div className="step-actions">
        <button
          className="secondary-action"
          onClick={() => setStatus(markCompanionInstalled())}
        >
          Mark installed (fallback)
        </button>
        <button
          className="secondary-action"
          onClick={() => setStatus(markCompanionMissing())}
        >
          Mark missing
        </button>
      </div>
    </section>
  );
}
