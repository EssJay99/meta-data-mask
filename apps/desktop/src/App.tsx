import { startTransition, useMemo, useState } from "react";

import { FileScrubPanel } from "./FileScrubPanel";
import { LeakGuardPanel } from "./LeakGuardPanel";
import { ClipboardPanel } from "./ClipboardPanel";
import { TrackerDnsPanel } from "./TrackerDnsPanel";
import { SensorPrivacyPanel } from "./SensorPrivacyPanel";
import { LanQuietPanel } from "./LanQuietPanel";
import { ShareCheckPanel } from "./ShareCheckPanel";
import { IdentityCoachPanel } from "./IdentityCoachPanel";
import { CompanionStatusPanel } from "./CompanionStatusPanel";
import { LicensePanel } from "./LicensePanel";
import { VpnPanel } from "./VpnPanel";
import { runLeakChecks, type LeakFinding } from "./lib/bridge";
import { auditSensors } from "./lib/sensorAudit";
import { getTrackerDnsStatus } from "./lib/trackerDns";
import { buildLanQuietReport } from "./lib/lanQuiet";
import {
  companionShieldState,
  loadCompanionStatus,
} from "./lib/companionStatus";

type ShieldId = "file" | "tracker" | "leak" | "sensor" | "clipboard" | "lan";
type ShieldState = "protected" | "attention" | "unknown";
type AppSection = "protection" | "share" | "identity" | "ownership";

type Shield = {
  id: ShieldId;
  name: string;
  description: string;
  state: ShieldState;
  enabled: boolean;
};

const initialShields: Shield[] = [
  {
    id: "file",
    name: "File Scrub",
    description: "Remove location and identity metadata before sharing.",
    state: "unknown",
    enabled: true,
  },
  {
    id: "tracker",
    name: "Tracker DNS",
    description: "Block known analytics and telemetry destinations.",
    state: "unknown",
    enabled: true,
  },
  {
    id: "leak",
    name: "Leak Guard",
    description: "Watch IP, DNS, IPv6, and WebRTC exposure.",
    state: "unknown",
    enabled: true,
  },
  {
    id: "sensor",
    name: "Sensor Privacy",
    description: "Audit camera, microphone, and location permissions.",
    state: "unknown",
    enabled: true,
  },
  {
    id: "clipboard",
    name: "Clipboard Hygiene",
    description: "Clear sensitive clipboard contents automatically.",
    state: "unknown",
    enabled: true,
  },
  {
    id: "lan",
    name: "LAN Quiet",
    description: "Reduce unnecessary local network discovery.",
    state: "unknown",
    enabled: true,
  },
];

const stateLabels: Record<ShieldState, string> = {
  protected: "Protected",
  attention: "Needs attention",
  unknown: "Not checked",
};

export function App() {
  const [shields, setShields] = useState(initialShields);
  const [isScanning, setIsScanning] = useState(false);
  const [section, setSection] = useState<AppSection>("protection");
  const [shareOverall, setShareOverall] = useState<
    "ready" | "attention" | "unknown"
  >("unknown");
  const [coachOverall, setCoachOverall] = useState<
    "protected" | "attention" | "unknown"
  >("unknown");
  const [vpnLikely, setVpnLikely] = useState(false);
  const [companionState, setCompanionState] = useState<ShieldState>(() =>
    companionShieldState(loadCompanionStatus()),
  );

  const enabledShields = useMemo(
    () => shields.filter((shield) => shield.enabled),
    [shields],
  );
  const protectedCount =
    enabledShields.filter((shield) => shield.state === "protected").length +
    (companionState === "protected" ? 1 : 0);
  const attentionCount =
    enabledShields.filter((shield) => shield.state === "attention").length +
    (companionState === "attention" ? 1 : 0);
  const measurable = protectedCount + attentionCount;
  const score =
    measurable === 0 ? 0 : Math.round((protectedCount / measurable) * 100);
  const headline =
    measurable === 0
      ? "unchecked"
      : score >= 70
        ? "partly protected"
        : "exposed";

  const fileEnabled = shields.find((shield) => shield.id === "file")?.enabled ?? false;
  const leakEnabled = shields.find((shield) => shield.id === "leak")?.enabled ?? false;
  const clipboardEnabled =
    shields.find((shield) => shield.id === "clipboard")?.enabled ?? false;
  const trackerEnabled =
    shields.find((shield) => shield.id === "tracker")?.enabled ?? false;
  const sensorEnabled =
    shields.find((shield) => shield.id === "sensor")?.enabled ?? false;
  const lanEnabled = shields.find((shield) => shield.id === "lan")?.enabled ?? false;

  const shareSnapshot = useMemo(
    () => ({
      fileState: shields.find((shield) => shield.id === "file")?.state ?? "unknown",
      leakState: shields.find((shield) => shield.id === "leak")?.state ?? "unknown",
      trackerState:
        shields.find((shield) => shield.id === "tracker")?.state ?? "unknown",
      vpnLikely,
      companionInstalled: companionState === "protected",
    }),
    [shields, vpnLikely, companionState],
  );

  function toggleShield(id: ShieldId) {
    startTransition(() => {
      setShields((current) =>
        current.map((shield) =>
          shield.id === id
            ? {
                ...shield,
                enabled: !shield.enabled,
                state: !shield.enabled ? "unknown" : shield.state,
              }
            : shield,
        ),
      );
    });
  }

  function updateShield(id: ShieldId, state: ShieldState) {
    startTransition(() => {
      setShields((current) =>
        current.map((shield) =>
          shield.id === id ? { ...shield, state } : shield,
        ),
      );
    });
  }

  async function runPrivacyCheck() {
    setIsScanning(true);
    try {
      if (leakEnabled) {
        const report = await runLeakChecks();
        applyLeakFindings(report.findings);
        setVpnLikely(report.vpnInterfaceSuspected);
      }
      if (trackerEnabled) {
        const status = getTrackerDnsStatus(true);
        updateShield(
          "tracker",
          status.systemDnsOverride ? "protected" : "attention",
        );
      }
      if (sensorEnabled) {
        const sensors = await auditSensors();
        updateShield("sensor", sensors.overall);
      }
      if (lanEnabled) {
        updateShield("lan", buildLanQuietReport().overall);
      }

      startTransition(() => {
        setShields((current) =>
          current.map((shield) => {
            if (!shield.enabled) {
              return shield;
            }
            if (
              shield.id === "clipboard" ||
              shield.id === "leak" ||
              shield.id === "tracker" ||
              shield.id === "sensor" ||
              shield.id === "lan"
            ) {
              return shield;
            }
            if (shield.id === "file" && shield.state === "unknown") {
              return shield;
            }
            if (shield.state === "unknown") {
              return { ...shield, state: "attention" };
            }
            return shield;
          }),
        );
      });
    } finally {
      setIsScanning(false);
    }
  }

  function applyLeakFindings(findings: LeakFinding[]) {
    const hasAttention = findings.some((finding) => finding.severity === "attention");
    const hasOk = findings.some((finding) => finding.severity === "ok");
    updateShield("leak", hasAttention ? "attention" : hasOk ? "protected" : "unknown");
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand">
          <Mark />
          <div>
            <strong>Meta Data Mask</strong>
            <span>Privacy belongs to you.</span>
          </div>
        </div>
        <button className="icon-button" aria-label="Open settings">
          <SettingsIcon />
        </button>
      </header>

      <nav className="section-nav" aria-label="Primary">
        <button
          className={`nav-pill ${section === "protection" ? "nav-pill--on" : ""}`}
          onClick={() => setSection("protection")}
        >
          Protection
        </button>
        <button
          className={`nav-pill ${section === "share" ? "nav-pill--on" : ""}`}
          onClick={() => setSection("share")}
        >
          Share Check
          <em data-tone={shareOverall}>{shareOverall}</em>
        </button>
        <button
          className={`nav-pill ${section === "identity" ? "nav-pill--on" : ""}`}
          onClick={() => setSection("identity")}
        >
          Identity Coach
          <em data-tone={coachOverall}>{coachOverall}</em>
        </button>
        <button
          className={`nav-pill ${section === "ownership" ? "nav-pill--on" : ""}`}
          onClick={() => setSection("ownership")}
        >
          Ownership
          <em>perpetual app</em>
        </button>
      </nav>

      {section === "protection" ? (
        <>
          <section className="status-composition" aria-labelledby="privacy-heading">
            <div className="status-copy">
              <p className="eyebrow">Local protection center</p>
              <h1 id="privacy-heading">
                Your device is <em>{headline}</em>
              </h1>
              <p className="summary">
                {measurable === 0
                  ? "Run a privacy check. Unknown protection is never counted as safe."
                  : `${protectedCount} of ${measurable} measured shields are verified.`}
              </p>
              <button
                className="primary-action"
                onClick={() => void runPrivacyCheck()}
                disabled={isScanning}
              >
                <ScanIcon />
                {isScanning ? "Checking your device…" : "Run privacy check"}
              </button>
            </div>

            <div
              className="score-orbit"
              style={{ "--score": `${score * 3.6}deg` } as React.CSSProperties}
              aria-label={`Privacy score ${score} percent`}
            >
              <div className="score-core">
                <span>{score}</span>
                <small>verified</small>
              </div>
            </div>
          </section>

          <section className="shields" aria-labelledby="shields-heading">
            <div className="section-heading">
              <div>
                <p className="eyebrow">On this machine</p>
                <h2 id="shields-heading">Privacy shields</h2>
              </div>
              <span className="local-only">Local-first · No activity telemetry</span>
            </div>

            <div className="shield-list">
              {shields.map((shield) => (
                <article className="shield-row" key={shield.id}>
                  <div className={`shield-symbol shield-symbol--${shield.state}`}>
                    <ShieldIcon />
                  </div>
                  <div className="shield-copy">
                    <div className="shield-title-line">
                      <h3>{shield.name}</h3>
                      <span className={`state state--${shield.state}`}>
                        {stateLabels[shield.state]}
                      </span>
                    </div>
                    <p>{shield.description}</p>
                  </div>
                  <button
                    className={`switch ${shield.enabled ? "switch--on" : ""}`}
                    role="switch"
                    aria-checked={shield.enabled}
                    aria-label={`${shield.enabled ? "Disable" : "Enable"} ${shield.name}`}
                    onClick={() => toggleShield(shield.id)}
                  >
                    <span />
                  </button>
                </article>
              ))}
            </div>
          </section>

          <FileScrubPanel
            enabled={fileEnabled}
            onScrubComplete={() => updateShield("file", "protected")}
          />

          <TrackerDnsPanel
            enabled={trackerEnabled}
            onStatus={(state) => updateShield("tracker", state)}
          />

          <LeakGuardPanel
            enabled={leakEnabled}
            onReport={(findings) => {
              applyLeakFindings(findings);
            }}
          />

          <SensorPrivacyPanel
            enabled={sensorEnabled}
            onStatus={(state) => updateShield("sensor", state)}
          />

          <LanQuietPanel
            enabled={lanEnabled}
            onStatus={(state) => updateShield("lan", state)}
          />

          <ClipboardPanel
            enabled={clipboardEnabled}
            onStatus={(isProtected) =>
              updateShield("clipboard", isProtected ? "protected" : "attention")
            }
          />

          <CompanionStatusPanel onStatus={setCompanionState} />

          <VpnPanel />
        </>
      ) : null}

      {section === "share" ? (
        <ShareCheckPanel
          snapshot={shareSnapshot}
          onOverall={setShareOverall}
          onOpenScrub={() => setSection("protection")}
        />
      ) : null}

      {section === "identity" ? (
        <IdentityCoachPanel onOverall={setCoachOverall} />
      ) : null}

      {section === "ownership" ? <LicensePanel /> : null}

      <footer>
        <span>App owned forever</span>
        <span>Any VPN supported</span>
        <span>Network VPN optional</span>
      </footer>
    </main>
  );
}

function Mark() {
  return (
    <svg viewBox="0 0 48 48" aria-hidden="true">
      <path d="M24 3 42 10v12c0 11.5-7.2 19.2-18 23C13.2 41.2 6 33.5 6 22V10l18-7Z" />
      <path d="M16 24.5 21.2 30 33 17.5" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2.7 20 6v5.4c0 5.1-3.2 8.6-8 10.3-4.8-1.7-8-5.2-8-10.3V6l8-3.3Z" />
    </svg>
  );
}

function ScanIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M4 8V4h4M16 4h4v4M20 16v4h-4M8 20H4v-4M8 12h8" />
    </svg>
  );
}

function SettingsIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4Z" />
      <path d="m19.4 15 .1.1 1.2 2.1-2.5 2.5-2.1-1.2-.1-.1a7.6 7.6 0 0 1-2 .8V22h-4v-2.8a7.6 7.6 0 0 1-2-.8l-.1.1-2.1 1.2-2.5-2.5 1.2-2.1.1-.1a7.6 7.6 0 0 1-.8-2H2V9h2.8a7.6 7.6 0 0 1 .8-2l-.1-.1-1.2-2.1 2.5-2.5 2.1 1.2.1.1a7.6 7.6 0 0 1 2-.8V2h4v.8a7.6 7.6 0 0 1 2 .8l.1-.1 2.1-1.2 2.5 2.5-1.2 2.1-.1.1a7.6 7.6 0 0 1 .8 2H22v4h-2.8a7.6 7.6 0 0 1-.8 2Z" />
    </svg>
  );
}
