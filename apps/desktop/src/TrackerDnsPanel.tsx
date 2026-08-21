import { useEffect, useMemo, useRef, useState } from "react";

import {
  applyHostsSinkhole,
  applySystemResolver,
  fetchHostsSinkholePlan,
  fetchSystemResolverPlan,
  fetchTrackerDnsStatus,
  getEmbeddedManifest,
  lookupDomain,
  rollbackHostsSinkhole,
  rollbackSystemResolver,
  startTrackerDnsFilter,
  stopTrackerDnsFilter,
  type HostsSinkholeApplyResult,
  type HostsSinkholePlan,
  type SystemResolverApplyResult,
  type SystemResolverPlan,
  type TrackerDnsStatus,
} from "./lib/trackerDns";

type TrackerDnsPanelProps = {
  enabled: boolean;
  onStatus: (state: "protected" | "attention" | "unknown") => void;
};

const HOSTS_CONSENT_SUMMARY =
  "I understand Mask will edit the system hosts file with a reversible, Marker-tagged Tracker DNS block, and that elevation plus MDM_HELPER_ALLOW_LIVE_HOSTS=1 are required for a live write.";

const RESOLVER_CONSENT_SUMMARY =
  "I understand Mask will point OS DNS at 127.0.0.1 (port 53) for the local filter, that the filter must already listen on :53, and that elevation plus MDM_HELPER_ALLOW_LIVE_RESOLVER=1 are required. This is reversible via rollback.";

export function TrackerDnsPanel({ enabled, onStatus }: TrackerDnsPanelProps) {
  const manifest = useMemo(() => getEmbeddedManifest(), []);
  const [status, setStatus] = useState<TrackerDnsStatus | null>(null);
  const [query, setQuery] = useState("www.google-analytics.com");
  const [lookup, setLookup] = useState<ReturnType<typeof lookupDomain> | null>(
    null,
  );
  const [hostsPlan, setHostsPlan] = useState<HostsSinkholePlan | null>(null);
  const [hostsResult, setHostsResult] = useState<HostsSinkholeApplyResult | null>(
    null,
  );
  const [hostsConsent, setHostsConsent] = useState(false);
  const [resolverPlan, setResolverPlan] = useState<SystemResolverPlan | null>(
    null,
  );
  const [resolverResult, setResolverResult] =
    useState<SystemResolverApplyResult | null>(null);
  const [resolverConsent, setResolverConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    let cancelled = false;
    async function refresh() {
      const next = await fetchTrackerDnsStatus(enabled);
      if (cancelled) {
        return;
      }
      setStatus(next);
      if (!enabled) {
        onStatusRef.current("unknown");
        return;
      }
      if (next.systemDnsOverride || (next.mode === "local_proxy" && next.filter?.running)) {
        onStatusRef.current("protected");
      } else {
        onStatusRef.current("attention");
      }
    }
    void refresh();
    return () => {
      cancelled = true;
    };
  }, [enabled]);

  async function startFilter() {
    setBusy(true);
    setError(null);
    try {
      const next = await startTrackerDnsFilter(false);
      setStatus(next);
      onStatusRef.current(
        next.systemDnsOverride || next.filter?.running ? "protected" : "attention",
      );
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Could not start local filter.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function startFilterOn53() {
    setBusy(true);
    setError(null);
    try {
      if (status?.filter?.running) {
        await stopTrackerDnsFilter();
      }
      const next = await startTrackerDnsFilter(true);
      setStatus(next);
      onStatusRef.current(
        next.systemDnsOverride || next.filter?.running ? "protected" : "attention",
      );
      if (!next.filterReadyForSystem) {
        setError(
          next.filter?.detail ??
            "Filter did not bind 127.0.0.1:53 — elevation required; system resolver apply will refuse ownership.",
        );
      }
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not start filter on port 53.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function stopFilter() {
    setBusy(true);
    setError(null);
    try {
      const next = await stopTrackerDnsFilter();
      setStatus(next);
      onStatusRef.current(
        next.systemDnsOverride ? "protected" : enabled ? "attention" : "unknown",
      );
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Could not stop local filter.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function showHostsPlan() {
    setBusy(true);
    setError(null);
    try {
      setHostsPlan(await fetchHostsSinkholePlan());
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Could not build hosts plan.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function showResolverPlan() {
    setBusy(true);
    setError(null);
    try {
      setResolverPlan(await fetchSystemResolverPlan());
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not build system resolver plan.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function applyHosts() {
    if (!hostsConsent) {
      setError("Confirm consent before applying the hosts sinkhole.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await applyHostsSinkhole(true);
      setHostsResult(result);
      const next = await fetchTrackerDnsStatus(enabled);
      setStatus(next);
      onStatusRef.current(
        next.systemDnsOverride || next.filter?.running ? "protected" : "attention",
      );
      if (!result.applied) {
        setError(result.detail);
      }
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Could not apply hosts sinkhole.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function rollbackHosts() {
    if (!hostsConsent) {
      setError("Confirm consent before rolling back the hosts sinkhole.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await rollbackHostsSinkhole(true);
      setHostsResult(result);
      const next = await fetchTrackerDnsStatus(enabled);
      setStatus(next);
      onStatusRef.current(
        next.systemDnsOverride || next.filter?.running ? "protected" : "attention",
      );
      if (!result.applied) {
        setError(result.detail);
      }
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not roll back hosts sinkhole.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function applyResolver() {
    if (!resolverConsent) {
      setError("Confirm consent before applying system resolver changes.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await applySystemResolver(true);
      setResolverResult(result);
      const next = await fetchTrackerDnsStatus(enabled);
      setStatus(next);
      onStatusRef.current(
        next.systemResolverOwned || next.systemDnsOverride || next.filter?.running
          ? "protected"
          : "attention",
      );
      if (!result.applied || !result.systemResolverOwned) {
        setError(result.detail);
      }
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not apply system resolver.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function rollbackResolver() {
    if (!resolverConsent) {
      setError("Confirm consent before rolling back system resolver changes.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await rollbackSystemResolver(true);
      setResolverResult(result);
      const next = await fetchTrackerDnsStatus(enabled);
      setStatus(next);
      onStatusRef.current(
        next.systemResolverOwned || next.systemDnsOverride || next.filter?.running
          ? "protected"
          : "attention",
      );
      if (!result.applied) {
        setError(result.detail);
      }
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not roll back system resolver.",
      );
    } finally {
      setBusy(false);
    }
  }

  function runLookup() {
    if (!enabled) {
      return;
    }
    setLookup(lookupDomain(query));
  }

  const filterRunning = Boolean(status?.filter?.running);

  return (
    <section className="tool-panel" aria-labelledby="tracker-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">DNS / trackers</p>
          <h2 id="tracker-heading">Tracker DNS</h2>
        </div>
        <span className="local-only">
          {status?.systemResolverOwned
            ? "System resolver owned"
            : status?.systemDnsOverride
              ? "Hosts override active"
              : filterRunning
                ? "Local proxy active"
                : "Local filter · guided system-wide"}
        </span>
      </div>

      <div className="status-chips" aria-label="Tracker DNS status">
        <StatusChip
          label="Blocklist"
          value={`${status?.listName ?? manifest.name} v${status?.listVersion ?? manifest.version}`}
          tone="ok"
        />
        <StatusChip
          label="Entries"
          value={String(status?.entryCount ?? manifest.entries.length)}
          tone="ok"
        />
        <StatusChip
          label="Signature"
          value={status?.signatureVerified ? "verified" : "lab unsigned"}
          tone={status?.signatureVerified ? "ok" : "unknown"}
        />
        <StatusChip
          label="Engine"
          value={modeLabel(status?.mode ?? "guided")}
          tone={
            filterRunning || status?.systemDnsOverride || status?.systemResolverOwned
              ? "ok"
              : "attention"
          }
        />
        <StatusChip
          label="Filter"
          value={
            filterRunning
              ? status?.filter?.bindAddr ?? "listening"
              : "stopped"
          }
          tone={filterRunning ? "ok" : "attention"}
        />
        <StatusChip
          label="System DNS"
          value={
            status?.systemResolverOwned
              ? "resolver verified"
              : status?.systemDnsOverride
                ? "hosts override on"
                : "pending / guided"
          }
          tone={
            status?.systemResolverOwned || status?.systemDnsOverride
              ? "ok"
              : "attention"
          }
        />
      </div>

      <p className="panel-empty">
        {status?.detail ??
          "Enable Tracker DNS, then start the local filter to sinkhole trackers."}
      </p>

      {filterRunning && status?.filter ? (
        <p className="panel-empty">
          Queries {status.filter.queriesTotal} · blocked{" "}
          {status.filter.blockedTotal} · forwarded {status.filter.forwardedTotal}
          {status.filter.upstreamAddr
            ? ` · upstream ${status.filter.upstreamAddr}`
            : ""}
        </p>
      ) : null}

      <div className="lookup-row">
        <button
          className="primary-action"
          disabled={!enabled || busy || filterRunning}
          onClick={() => void startFilter()}
        >
          {busy ? "Working…" : "Start local filter"}
        </button>
        <button
          className="secondary-action"
          disabled={!enabled || busy || !filterRunning}
          onClick={() => void stopFilter()}
        >
          Stop filter
        </button>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => void startFilterOn53()}
          title="Requires elevation to bind 127.0.0.1:53"
        >
          Start on :53
        </button>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => void showHostsPlan()}
        >
          Hosts sinkhole plan
        </button>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => void showResolverPlan()}
        >
          System resolver plan
        </button>
      </div>

      {hostsPlan ? (
        <div className="hosts-consent">
          <label className="consent-label">
            <input
              type="checkbox"
              checked={hostsConsent}
              disabled={!enabled || busy}
              onChange={(event) => setHostsConsent(event.target.checked)}
            />
            <span>{HOSTS_CONSENT_SUMMARY}</span>
          </label>
          <p className="panel-empty">
            Target {hostsPlan.hostsPath}
            {hostsPlan.alreadyApplied ? " · Mask block already present" : ""}
            {" · "}
            {hostsPlan.liveGateEnabled
              ? "live gate on"
              : `live gate off (${hostsPlan.liveGateEnv}=1 required)`}
            {hostsPlan.requiresElevation ? " · elevation required" : ""}
          </p>
          <div className="lookup-row">
            <button
              className="primary-action"
              disabled={!enabled || busy || !hostsConsent}
              onClick={() => void applyHosts()}
            >
              Apply hosts sinkhole
            </button>
            <button
              className="secondary-action"
              disabled={!enabled || busy || !hostsConsent}
              onClick={() => void rollbackHosts()}
            >
              Rollback hosts block
            </button>
          </div>
          {hostsResult ? (
            <p className="panel-empty">
              {hostsResult.applied ? "Applied: " : "Not applied: "}
              {hostsResult.detail}
            </p>
          ) : null}
        </div>
      ) : null}

      {resolverPlan ? (
        <div className="hosts-consent">
          <label className="consent-label">
            <input
              type="checkbox"
              checked={resolverConsent}
              disabled={!enabled || busy}
              onChange={(event) => setResolverConsent(event.target.checked)}
            />
            <span>{RESOLVER_CONSENT_SUMMARY}</span>
          </label>
          <p className="panel-empty">
            {resolverPlan.platform} · {resolverPlan.serviceOrIface} · target{" "}
            {resolverPlan.targetServer} · filter {resolverPlan.filterBindAddr}
            {resolverPlan.filterReadyForSystem
              ? " · filter ready for system"
              : " · filter not on :53"}
            {resolverPlan.alreadyPointed ? " · already pointed" : ""}
            {" · "}
            {resolverPlan.liveGateEnabled
              ? "live gate on"
              : `live gate off (${resolverPlan.liveGateEnv}=1 required)`}
            {resolverPlan.requiresElevation ? " · elevation required" : ""}
          </p>
          <div className="lookup-row">
            <button
              className="primary-action"
              disabled={!enabled || busy || !resolverConsent}
              onClick={() => void applyResolver()}
            >
              Apply system resolver
            </button>
            <button
              className="secondary-action"
              disabled={!enabled || busy || !resolverConsent}
              onClick={() => void rollbackResolver()}
            >
              Rollback system resolver
            </button>
          </div>
          {resolverResult ? (
            <p className="panel-empty">
              {resolverResult.systemResolverOwned
                ? "Verified owned: "
                : resolverResult.applied
                  ? "Applied without ownership claim: "
                  : "Not applied: "}
              {resolverResult.detail}
            </p>
          ) : null}
        </div>
      ) : null}

      {error ? <p className="panel-error">{error}</p> : null}

      {status?.guidedSteps && status.guidedSteps.length > 0 ? (
        <ol className="compact-list">
          {status.guidedSteps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      ) : null}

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
          List lookup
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

      {hostsPlan ? (
        <details className="manifest-details" open>
          <summary>
            Reversible hosts plan ({hostsPlan.domainLines} lines)
          </summary>
          <pre className="hosts-preview">{hostsPlan.block}</pre>
          <p className="panel-empty">{hostsPlan.detail}</p>
        </details>
      ) : null}

      <details className="manifest-details">
        <summary>
          Curated categories ({manifest.entries.length} domains)
        </summary>
        <ul className="compact-list">
          {manifest.entries.slice(0, 16).map((entry) => (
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
    case "local_proxy":
      return "local proxy";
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
