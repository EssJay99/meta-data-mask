import { useEffect, useMemo, useRef, useState } from "react";

import {
  getEmbeddedManifest,
  getTrackerDnsStatus,
  lookupDomain,
  type TrackerDnsStatus,
} from "./lib/trackerDns";

type TrackerDnsPanelProps = {
  enabled: boolean;
  onStatus: (state: "protected" | "attention" | "unknown") => void;
};

export function TrackerDnsPanel({ enabled, onStatus }: TrackerDnsPanelProps) {
  const status = useMemo(() => getTrackerDnsStatus(enabled), [enabled]);
  const manifest = useMemo(() => getEmbeddedManifest(), []);
  const [query, setQuery] = useState("www.google-analytics.com");
  const [lookup, setLookup] = useState<ReturnType<typeof lookupDomain> | null>(
    null,
  );
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    if (!enabled) {
      onStatusRef.current("unknown");
      return;
    }
    // Honest: list is ready, system DNS override is not — attention.
    onStatusRef.current("attention");
  }, [enabled]);

  function runLookup() {
    if (!enabled) {
      return;
    }
    setLookup(lookupDomain(query));
  }

  return (
    <section className="tool-panel" aria-labelledby="tracker-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">DNS / trackers</p>
          <h2 id="tracker-heading">Tracker DNS</h2>
        </div>
        <span className="local-only">
          Stub resolver · no system DNS hijack
        </span>
      </div>

      <div className="status-chips" aria-label="Tracker DNS status">
        <StatusChip
          label="Blocklist"
          value={`${status.listName} v${status.listVersion}`}
          tone="ok"
        />
        <StatusChip
          label="Entries"
          value={String(status.entryCount)}
          tone="ok"
        />
        <StatusChip
          label="Signature"
          value={status.signatureVerified ? "verified" : "lab unsigned"}
          tone={status.signatureVerified ? "ok" : "unknown"}
        />
        <StatusChip
          label="Engine"
          value={modeLabel(status.mode)}
          tone={status.systemDnsOverride ? "ok" : "attention"}
        />
        <StatusChip
          label="System DNS"
          value={status.systemDnsOverride ? "override on" : "pending / guided"}
          tone={status.systemDnsOverride ? "ok" : "attention"}
        />
      </div>

      <p className="panel-empty">{status.detail}</p>

      <div className="lookup-row">
        <input
          className="text-input"
          value={query}
          disabled={!enabled}
          aria-label="Domain to look up"
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              runLookup();
            }
          }}
        />
        <button
          className="secondary-action"
          disabled={!enabled}
          onClick={runLookup}
        >
          Stub lookup
        </button>
      </div>

      {lookup ? (
        <p
          className={`lookup-result lookup-result--${lookup.blocked ? "blocked" : "clear"}`}
        >
          {lookup.blocked
            ? `Would sinkhole ${lookup.host} (matched ${lookup.matched}).`
            : `${lookup.host} is not on the curated list.`}
        </p>
      ) : null}

      <details className="manifest-details">
        <summary>
          Curated categories ({manifest.entries.length} lab domains)
        </summary>
        <ul className="compact-list">
          {manifest.entries.slice(0, 12).map((entry) => (
            <li key={entry.domain}>
              <strong>{entry.domain}</strong>
              <span>{entry.category}</span>
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}

function modeLabel(mode: TrackerDnsStatus["mode"]): string {
  switch (mode) {
    case "stub":
      return "stub";
    case "guided":
      return "guided";
    case "system_pending":
      return "system pending";
    default: {
      const _exhaustive: never = mode;
      return _exhaustive;
    }
  }
}

function StatusChip({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: "ok" | "attention" | "unknown";
}) {
  return (
    <div className={`status-chip status-chip--${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
