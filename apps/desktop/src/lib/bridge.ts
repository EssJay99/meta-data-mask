import { inspectMediaBytes, scrubMediaBytes } from "./scrubMedia";
import {
  runBrowserLeakChecks,
  type LeakFinding,
  type LeakReport,
} from "./leakChecks";

export type { LeakFinding, LeakReport };

type TauriInvoke = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

export type LicenseStatus = {
  state: "active" | "unlicensed" | "invalid" | "unavailable";
  detail: string;
  licenseId?: string | null;
  issuedAtUnix?: number | null;
  deviceLimit?: number | null;
  localFeaturesPerpetual: boolean;
  vpnEntitlement: "separate_optional_subscription";
  publicKeyFingerprint?: string | null;
  matchedKid?: string | null;
  matchedCurrent?: boolean | null;
  rotationWindowOpen?: boolean;
  previousPublicKeyFingerprint?: string | null;
  previousValidUntilUnix?: number | null;
};

export type VpnStatus = {
  mode:
    | "none"
    | "bring_your_own"
    | "our_vpn_pending"
    | "our_vpn_connected"
    | "mask_managed_pending"
    | "mask_managed_connected";
  entitlement: "not_subscribed" | "active" | "expired" | "unavailable";
  tunnelUp: boolean;
  configPresent: boolean;
  detail: string;
  localShieldsIndependent: boolean;
  management?: "external" | "mask_managed";
  killSwitchEligible?: boolean;
  killSwitchActive?: boolean;
  connectionReady?: boolean;
  profileSource?: "bring_your_own" | "lab" | "operated" | null;
  helperLifecycle?: string | null;
  helperPlatform?: string | null;
  claimsConnected?: boolean;
  helperTransport?:
    | "out_of_process"
    | "in_process_fallback"
    | "unix_socket"
    | "named_pipe"
    | string;
  helperPresence?: "installed" | "missing" | "unreachable" | "unknown" | string;
  helperClaimsSigned?: boolean;
  helperSigningState?: "signed" | "unsigned_dev" | "unknown" | "missing" | string;
  dropWatcherRunning?: boolean;
};

export type VpnImportResult = {
  ok: boolean;
  source: string;
  management: string;
  killSwitchRequested: boolean;
  endpoint?: string | null;
  address: string;
  detail: string;
};

export type VpnConnectionPlan = {
  appliesChanges: boolean;
  requiresElevation: boolean;
  requiresUserConsent: boolean;
  management: string;
  steps: string[];
  rollback: string[];
  detail: string;
  killSwitchSummary?: string | null;
  helperPlatform?: string;
  helperElevationAvailable?: boolean;
  helperApplySupported?: boolean;
  helperPresence?: string;
  helperTransport?: string;
};

export type VpnHelperApplyResult = {
  applied: boolean;
  tunnelUp: boolean;
  killSwitchActive: boolean;
  claimsConnected: boolean;
  lifecycle: string;
  detail: string;
  platform: string;
  requiresElevation: boolean;
  helperTransport?: string;
};

export type HelperInstallStatus = {
  presence: string;
  endpoint: string;
  transport: string;
  detail: string;
  /** True only after codesign verification; never true for unsigned/dev. */
  claimsSigned: boolean;
  signingState: "signed" | "unsigned_dev" | "unknown" | "missing" | string;
};

export type HelperBootstrapPlan = {
  mode: string;
  label: string;
  binaryPath: string;
  socketPath: string;
  plistPath: string;
  requiresRoot: boolean;
  claimsSigned: boolean;
  appliesChanges: boolean;
  platform: string;
  steps: string[];
  detail: string;
};

export type NativeCompanionStatus = {
  state: "installed" | "missing" | "stale" | "unavailable";
  version?: string | null;
  detail: string;
  updatedAt?: number | null;
  bridge: string;
  settings?: {
    blockTrackers: boolean;
    cleanLinks: boolean;
    fingerprintResistance: boolean;
    pixelHints: boolean;
  } | null;
};

function getInvoke(): TauriInvoke | null {
  const candidate = (
    window as Window & {
      __TAURI_INTERNALS__?: { invoke?: TauriInvoke };
    }
  ).__TAURI_INTERNALS__?.invoke;
  return candidate ?? null;
}

export async function scrubFileBytes(bytes: Uint8Array): Promise<{
  format: string;
  removedSegments: number;
  bytes: Uint8Array;
}> {
  const invoke = getInvoke();
  if (invoke) {
    const result = await invoke<{
      format: string;
      removedSegments: number;
      outputBase64: string;
    }>("scrub_media", { bytes: Array.from(bytes) });
    return {
      format: result.format,
      removedSegments: result.removedSegments,
      bytes: base64ToBytes(result.outputBase64),
    };
  }

  const scrubbed = scrubMediaBytes(bytes);
  return {
    format: scrubbed.format,
    removedSegments: scrubbed.removedSegments,
    bytes: scrubbed.bytes,
  };
}

export async function inspectFileBytes(bytes: Uint8Array) {
  const invoke = getInvoke();
  if (invoke) {
    return invoke<{
      format: string;
      metadataSegments: number;
      hasIdentityMetadata: boolean;
    }>("inspect_media", { bytes: Array.from(bytes) });
  }
  return inspectMediaBytes(bytes);
}

export async function runLeakChecks(): Promise<LeakReport> {
  const invoke = getInvoke();
  const browser = await runBrowserLeakChecks();

  if (!invoke) {
    return browser;
  }

  try {
    const local = await invoke<{
      findings: Array<{
        id: string;
        title: string;
        severity: string;
        detail: string;
      }>;
      vpn_interface_suspected?: boolean;
      vpnInterfaceSuspected?: boolean;
    }>("run_local_leak_checks");

    const mapped: LeakFinding[] = local.findings.map((finding) => ({
      id: finding.id,
      title: finding.title,
      severity: normalizeSeverity(finding.severity),
      detail: finding.detail,
    }));

    const byId = new Map<string, LeakFinding>();
    for (const finding of [...mapped, ...browser.findings]) {
      if (!byId.has(finding.id)) {
        byId.set(finding.id, finding);
      }
    }

    return {
      findings: [...byId.values()],
      vpnInterfaceSuspected: Boolean(
        local.vpnInterfaceSuspected ?? local.vpn_interface_suspected,
      ),
    };
  } catch {
    return browser;
  }
}

export async function getLicenseStatus(): Promise<LicenseStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    return {
      state: "unavailable",
      detail:
        "Native offline signature verification is available in the Tauri app, not the Vite browser preview.",
      localFeaturesPerpetual: false,
      vpnEntitlement: "separate_optional_subscription",
      publicKeyFingerprint: null,
      matchedKid: null,
      matchedCurrent: null,
      rotationWindowOpen: false,
      previousPublicKeyFingerprint: null,
      previousValidUntilUnix: null,
    };
  }
  return invoke<LicenseStatus>("license_status");
}

export async function activateLicense(
  encodedLicense: string,
): Promise<LicenseStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error(
      "Open the native Tauri app to verify and store a signed perpetual license.",
    );
  }
  return invoke<LicenseStatus>("activate_license", {
    encodedLicense,
  });
}

export async function deactivateLocalLicense(): Promise<LicenseStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Native local license storage is unavailable in this preview.");
  }
  return invoke<LicenseStatus>("deactivate_local_license");
}

export async function getNativeCompanionStatus(): Promise<NativeCompanionStatus | null> {
  const invoke = getInvoke();
  if (!invoke) {
    return null;
  }
  return invoke<NativeCompanionStatus>("companion_status");
}

export async function getVpnStatus(options?: {
  ourConfigPresent?: boolean;
  entitlement?: VpnStatus["entitlement"];
}): Promise<VpnStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    return {
      mode: "none",
      entitlement: options?.entitlement ?? "not_subscribed",
      tunnelUp: false,
      configPresent: Boolean(options?.ourConfigPresent),
      detail:
        "Native VPN status is available in the Tauri app. Local shields remain VPN-agnostic in this preview.",
      localShieldsIndependent: true,
      management: "external",
      killSwitchEligible: false,
      killSwitchActive: false,
      connectionReady: false,
      profileSource: null,
      helperLifecycle: null,
      helperPlatform: null,
      claimsConnected: false,
      helperTransport: "in_process_fallback",
      helperPresence: "missing",
    };
  }
  return invoke<VpnStatus>("vpn_status", {
    ourConfigPresent: Boolean(options?.ourConfigPresent),
    entitlement: options?.entitlement ?? "not_subscribed",
  });
}

export async function importWireGuardProfile(options: {
  confText: string;
  source: "bring_your_own" | "lab" | "operated";
  killSwitchRequested: boolean;
}): Promise<VpnImportResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error(
      "Open the native Tauri app to import a WireGuard profile. Vite preview cannot store native profiles.",
    );
  }
  return invoke<VpnImportResult>("import_wireguard_profile", {
    confText: options.confText,
    source: options.source,
    killSwitchRequested: options.killSwitchRequested,
  });
}

export async function getHelperInstallStatus(): Promise<HelperInstallStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    return {
      presence: "missing",
      endpoint: "",
      transport: "unavailable",
      detail: "Helper status requires the native Tauri app.",
      claimsSigned: false,
      signingState: "missing",
    };
  }
  return invoke<HelperInstallStatus>("helper_install_status");
}

export async function getHelperBootstrapPlan(options?: {
  mode?:
    | "unsigned_dev"
    | "signed"
    | "signed_ready"
    | "windows_dev"
    | "windows_unsigned_dev"
    | "windows_signed"
    | "windows_signed_ready"
    | string;
  binaryPath?: string;
}): Promise<HelperBootstrapPlan> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Helper bootstrap planning requires the native Tauri app.");
  }
  return invoke<HelperBootstrapPlan>("helper_bootstrap_plan", {
    mode: options?.mode ?? "unsigned_dev",
    binaryPath: options?.binaryPath ?? null,
  });
}

export async function planVpnConnection(): Promise<VpnConnectionPlan> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Connection planning requires the native Tauri app.");
  }
  return invoke<VpnConnectionPlan>("plan_vpn_connection");
}

export async function applyVpnConnection(userConsent: boolean): Promise<VpnHelperApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Tunnel apply requires the native Tauri app.");
  }
  return invoke<VpnHelperApplyResult>("apply_vpn_connection", { userConsent });
}

export async function teardownVpnConnection(
  userConsent: boolean,
): Promise<VpnHelperApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Tunnel teardown requires the native Tauri app.");
  }
  return invoke<VpnHelperApplyResult>("teardown_vpn_connection", { userConsent });
}

export async function acknowledgeVpnTunnelDrop(): Promise<VpnHelperApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Tunnel drop handling requires the native Tauri app.");
  }
  return invoke<VpnHelperApplyResult>("acknowledge_vpn_tunnel_drop");
}

export async function clearVpnProfile(): Promise<void> {
  const invoke = getInvoke();
  if (!invoke) {
    return;
  }
  await invoke("clear_vpn_profile");
}

function normalizeSeverity(value: string): LeakFinding["severity"] {
  if (value === "ok" || value === "attention" || value === "unknown") {
    return value;
  }
  return "unknown";
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}
