import { useEffect, useState } from "react";

import {
  activateLicense,
  deactivateLocalLicense,
  getLicenseStatus,
  type LicenseStatus,
} from "./lib/bridge";

const unavailable: LicenseStatus = {
  state: "unavailable",
  detail: "Checking native license storage…",
  localFeaturesPerpetual: false,
  vpnEntitlement: "separate_optional_subscription",
  publicKeyFingerprint: null,
  matchedKid: null,
  matchedCurrent: null,
  rotationWindowOpen: false,
  previousPublicKeyFingerprint: null,
  previousValidUntilUnix: null,
};

export function LicensePanel() {
  const [status, setStatus] = useState<LicenseStatus>(unavailable);
  const [licenseText, setLicenseText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void refreshStatus();
  }, []);

  async function refreshStatus() {
    setStatus(await getLicenseStatus());
  }

  async function activate() {
    setBusy(true);
    setError(null);
    try {
      const next = await activateLicense(licenseText.trim());
      setStatus(next);
      setLicenseText("");
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "License activation failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function deactivate() {
    setBusy(true);
    setError(null);
    try {
      setStatus(await deactivateLocalLicense());
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Local deactivation failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="tool-panel" aria-labelledby="license-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Buy once · own forever</p>
          <h2 id="license-heading">Perpetual app license</h2>
        </div>
        <span className="local-only">Ed25519 · offline verification</span>
      </div>

      <div className="status-chips" aria-label="License status">
        <div className={`status-chip status-chip--${tone(status.state)}`}>
          <span>App license</span>
          <strong>{status.state}</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Local features</span>
          <strong>
            {status.localFeaturesPerpetual ? "perpetual" : "not activated"}
          </strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Our VPN</span>
          <strong>separate optional subscription</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>Issuer fingerprint</span>
          <strong>{status.publicKeyFingerprint ?? "embedded"}</strong>
        </div>
        <div
          className={`status-chip status-chip--${
            status.rotationWindowOpen ? "attention" : "unknown"
          }`}
        >
          <span>Rotation window</span>
          <strong>
            {status.previousPublicKeyFingerprint
              ? status.rotationWindowOpen
                ? "open"
                : "closed"
              : "single key"}
          </strong>
        </div>
      </div>

      <p className="panel-empty">{status.detail}</p>

      {status.state === "active" ? (
        <dl className="license-details">
          <div>
            <dt>License ID</dt>
            <dd>{status.licenseId ?? "—"}</dd>
          </div>
          <div>
            <dt>Device allowance</dt>
            <dd>{status.deviceLimit ?? "—"}</dd>
          </div>
          <div>
            <dt>Issued</dt>
            <dd>
              {status.issuedAtUnix
                ? new Date(status.issuedAtUnix * 1000).toLocaleDateString()
                : "—"}
            </dd>
          </div>
          <div>
            <dt>Matched kid</dt>
            <dd>{status.matchedKid ?? "—"}</dd>
          </div>
        </dl>
      ) : (
        <>
          <label className="license-input-label" htmlFor="license-text">
            Signed license text
          </label>
          <textarea
            id="license-text"
            className="license-input"
            value={licenseText}
            spellCheck={false}
            autoComplete="off"
            placeholder='{"payload":"…","signature":"…"}'
            onChange={(event) => setLicenseText(event.target.value)}
          />
          <p className="panel-empty">
            Verification happens locally. The signed license contains an opaque
            license ID, issue time, and device allowance—not browsing activity.
          </p>
        </>
      )}

      {error ? <p className="form-error">{error}</p> : null}

      <div className="step-actions">
        {status.state === "active" ? (
          <button
            className="secondary-action"
            disabled={busy}
            onClick={() => void deactivate()}
          >
            Remove from this device
          </button>
        ) : (
          <button
            className="primary-action"
            disabled={busy || licenseText.trim().length === 0}
            onClick={() => void activate()}
          >
            {busy ? "Verifying…" : "Verify & activate offline"}
          </button>
        )}
        <button
          className="secondary-action"
          disabled={busy}
          onClick={() => void refreshStatus()}
        >
          Refresh status
        </button>
      </div>
    </section>
  );
}

function tone(
  state: LicenseStatus["state"],
): "ok" | "attention" | "unknown" {
  switch (state) {
    case "active":
      return "ok";
    case "invalid":
      return "attention";
    case "unlicensed":
    case "unavailable":
      return "unknown";
    default: {
      const exhaustive: never = state;
      return exhaustive;
    }
  }
}
