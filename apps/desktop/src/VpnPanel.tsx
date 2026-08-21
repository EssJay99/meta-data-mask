import { useEffect, useRef, useState } from "react";

import {
  applyVpnConnection,
  clearVpnProfile,
  getVpnStatus,
  importWireGuardProfile,
  planVpnConnection,
  teardownVpnConnection,
  type VpnConnectionPlan,
  type VpnStatus,
} from "./lib/bridge";
import {
  loadVpnPreferences,
  saveVpnPreferences,
  type VpnPreferences,
} from "./lib/vpnStatus";

type VpnPanelProps = {
  onStatus?: (status: VpnStatus) => void;
};

const SAMPLE_LAB = `[Interface]
Address = 10.66.0.2/32
PrivateKeyRef = /secure/mdm-lab-client.key
DNS = 10.66.0.1

[Peer]
PublicKey = SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`;

export function VpnPanel({ onStatus }: VpnPanelProps) {
  const [preferences, setPreferences] = useState<VpnPreferences>(() =>
    loadVpnPreferences(),
  );
  const [status, setStatus] = useState<VpnStatus | null>(null);
  const [confText, setConfText] = useState(SAMPLE_LAB);
  const [source, setSource] = useState<"bring_your_own" | "lab" | "operated">(
    "bring_your_own",
  );
  const [killSwitchRequested, setKillSwitchRequested] = useState(false);
  const [userConsent, setUserConsent] = useState(false);
  const [plan, setPlan] = useState<VpnConnectionPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    let cancelled = false;
    async function refresh() {
      const next = await getVpnStatus({
        ourConfigPresent: preferences.ourConfigPresent,
        entitlement: preferences.entitlement,
      });
      if (cancelled) {
        return;
      }
      setStatus(next);
      onStatusRef.current?.(next);
    }
    void refresh();
    return () => {
      cancelled = true;
    };
  }, [preferences, plan, refreshToken]);

  function updatePreferences(next: VpnPreferences) {
    setPreferences(saveVpnPreferences(next));
  }

  async function importProfile() {
    setBusy(true);
    setError(null);
    setPlan(null);
    try {
      const result = await importWireGuardProfile({
        confText,
        source,
        killSwitchRequested:
          source === "bring_your_own" ? false : killSwitchRequested,
      });
      updatePreferences({
        ...preferences,
        ourConfigPresent: true,
        // Core product never requires a VPN subscription entitlement.
        entitlement: preferences.entitlement,
      });
      setError(null);
      setStatus((current) =>
        current
          ? {
              ...current,
              configPresent: true,
              detail: result.detail,
              profileSource: source,
              management:
                source === "bring_your_own" ? "external" : "mask_managed",
              killSwitchEligible: source !== "bring_your_own",
              claimsConnected: false,
            }
          : current,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Import failed.");
    } finally {
      setBusy(false);
    }
  }

  async function prepareConnect() {
    setBusy(true);
    setError(null);
    try {
      const next = await planVpnConnection();
      setPlan(next);
      if (next.appliesChanges) {
        setError(
          "Unsafe plan: prepare-connect must stay non-mutating; use consent + apply for changes.",
        );
      }
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Unable to prepare connection.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function applyConnect() {
    setBusy(true);
    setError(null);
    try {
      const result = await applyVpnConnection(userConsent);
      setRefreshToken((value) => value + 1);
      if (!result.claimsConnected) {
        setError(result.detail);
      }
      setUserConsent(false);
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Unable to apply tunnel.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function teardown() {
    setBusy(true);
    setError(null);
    try {
      await teardownVpnConnection(userConsent);
      setRefreshToken((value) => value + 1);
      setUserConsent(false);
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Unable to tear down tunnel.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function clearProfile() {
    setBusy(true);
    setError(null);
    setPlan(null);
    try {
      await clearVpnProfile();
      updatePreferences({
        ...preferences,
        ourConfigPresent: false,
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to clear profile.");
    } finally {
      setBusy(false);
    }
  }

  const maskManaged = source !== "bring_your_own";

  return (
    <section className="tool-panel" aria-labelledby="vpn-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Optional · bring your own</p>
          <h2 id="vpn-heading">WireGuard / VPN</h2>
        </div>
        <span className="local-only">Never gates local shields</span>
      </div>

      <p className="panel-empty">
        Paste a standard WireGuard config from any provider or your lab. Prefer
        <code> PrivateKeyRef </code> paths — never paste live private keys into
        chat logs. Mask will not claim connected until a tunnel is verified.
      </p>

      <div className="status-chips" aria-label="VPN status">
        <div className={`status-chip status-chip--${vpnTone(status)}`}>
          <span>Mode</span>
          <strong>{status?.mode.replaceAll("_", " ") ?? "checking"}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Tunnel</span>
          <strong>
            {status?.claimsConnected || status?.tunnelUp ? "up" : "not connected"}
          </strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Kill switch</span>
          <strong>
            {status?.killSwitchEligible
              ? status.killSwitchActive
                ? "active"
                : "eligible"
              : "external only"}
          </strong>
        </div>
        <div className="status-chip status-chip--ok">
          <span>Local shields</span>
          <strong>independent</strong>
        </div>
      </div>

      <p className="panel-empty">
        {status?.detail ??
          "Checking for a tunnel interface without changing routing."}
      </p>
      {status?.helperLifecycle || status?.helperPresence ? (
        <p className="panel-empty">
          Helper: {status?.helperLifecycle ?? "idle"}
          {status?.helperPlatform ? ` · ${status.helperPlatform}` : ""}
          {status?.helperTransport ? ` · ${status.helperTransport}` : ""}
          {status?.helperPresence ? ` · ${status.helperPresence}` : ""}
          {status?.helperSigningState
            ? ` · signing ${status.helperSigningState}`
            : ""}
          {status?.helperClaimsSigned
            ? " · claims signed"
            : " · not claiming signed"}
          {status?.dropWatcherRunning ? " · drop watcher on" : ""}
          {status?.claimsConnected
            ? " · verified connected"
            : " · not claiming connected"}
        </p>
      ) : null}

      <label className="license-input-label" htmlFor="vpn-source">
        Profile source
      </label>
      <div className="step-actions">
        <button
          className={`secondary-action ${source === "bring_your_own" ? "nav-pill--on" : ""}`}
          onClick={() => {
            setSource("bring_your_own");
            setKillSwitchRequested(false);
          }}
        >
          BYO
        </button>
        <button
          className={`secondary-action ${source === "lab" ? "nav-pill--on" : ""}`}
          onClick={() => {
            setSource("lab");
            setKillSwitchRequested(true);
          }}
        >
          Lab
        </button>
        <button
          className={`secondary-action ${source === "operated" ? "nav-pill--on" : ""}`}
          onClick={() => {
            setSource("operated");
            setKillSwitchRequested(true);
          }}
        >
          Self-host
        </button>
      </div>

      <label className="license-input-label" htmlFor="vpn-conf">
        WireGuard config (PrivateKeyRef only — no inline private keys)
      </label>
      <textarea
        id="vpn-conf"
        className="license-input"
        value={confText}
        spellCheck={false}
        autoComplete="off"
        onChange={(event) => setConfText(event.target.value)}
      />

      {maskManaged ? (
        <label className="panel-empty">
          <input
            type="checkbox"
            checked={killSwitchRequested}
            onChange={(event) => setKillSwitchRequested(event.target.checked)}
          />{" "}
          Request Mask-managed kill switch (opt-in; fail-closed after verified
          apply if the tunnel drops)
        </label>
      ) : (
        <p className="panel-empty">
          BYO tunnels stay external: Mask will not own kill switch for third-party
          VPNs.
        </p>
      )}

      {maskManaged ? (
        <label className="panel-empty">
          <input
            type="checkbox"
            checked={userConsent}
            onChange={(event) => setUserConsent(event.target.checked)}
          />{" "}
          I consent to elevated Mask-managed tunnel / kill-switch changes (reversible)
        </label>
      ) : null}

      {error ? <p className="form-error">{error}</p> : null}

      {plan ? (
        <div className="lookup-result">
          <p>
            <strong>Connection plan</strong> — applies changes:{" "}
            {plan.appliesChanges ? "yes" : "no"}; elevation:{" "}
            {plan.requiresElevation ? "required" : "no"}; consent:{" "}
            {plan.requiresUserConsent ? "required" : "no"}
          </p>
          {plan.helperPlatform ? (
            <p className="panel-empty">
              Helper platform: {plan.helperPlatform}
              {plan.helperApplySupported ? "" : " (apply unavailable)"}
              {plan.helperElevationAvailable
                ? " · elevation available"
                : " · elevation required"}
            </p>
          ) : null}
          <ol className="compact-list">
            {plan.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
          {plan.killSwitchSummary ? <p>{plan.killSwitchSummary}</p> : null}
          <p className="panel-empty">{plan.detail}</p>
        </div>
      ) : null}

      <div className="step-actions">
        <button
          className="primary-action"
          disabled={busy || confText.trim().length === 0}
          onClick={() => void importProfile()}
        >
          {busy ? "Working…" : "Import profile"}
        </button>
        <button
          className="secondary-action"
          disabled={busy}
          onClick={() => void prepareConnect()}
        >
          Prepare connect
        </button>
        <button
          className="secondary-action"
          disabled={busy || !maskManaged || !userConsent}
          onClick={() => void applyConnect()}
        >
          Apply (consented)
        </button>
        <button
          className="secondary-action"
          disabled={busy || !maskManaged || !userConsent}
          onClick={() => void teardown()}
        >
          Teardown
        </button>
        <button
          className="secondary-action"
          disabled={busy}
          onClick={() => void clearProfile()}
        >
          Clear profile
        </button>
      </div>
    </section>
  );
}

function vpnTone(status: VpnStatus | null): "ok" | "attention" | "unknown" {
  if (!status) {
    return "unknown";
  }
  if (
    (status.mode === "our_vpn_connected" ||
      status.mode === "mask_managed_connected") &&
    !status.claimsConnected
  ) {
    return "attention";
  }
  switch (status.mode) {
    case "bring_your_own":
    case "our_vpn_connected":
    case "mask_managed_connected":
      return "ok";
    case "our_vpn_pending":
    case "mask_managed_pending":
      return "attention";
    case "none":
      return "unknown";
    default: {
      const exhaustive: never = status.mode;
      return exhaustive;
    }
  }
}
