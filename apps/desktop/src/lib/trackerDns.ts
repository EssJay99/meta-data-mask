import manifestJson from "../data/blocklist.v1.json";

export type BlocklistCategory =
  | "analytics"
  | "advertising"
  | "telemetry"
  | "fingerprinting"
  | "malicious"
  | "other";

export type DnsEngineMode = "stub" | "local_proxy" | "guided" | "system_pending";

export type BlocklistEntry = {
  domain: string;
  category: BlocklistCategory;
  note?: string | null;
};

export type BlocklistManifest = {
  version: number;
  name: string;
  generated_at_unix: number;
  entries: BlocklistEntry[];
  signature?: string | null;
  key_id?: string | null;
};

export type DnsFilterRuntimeStatus = {
  running: boolean;
  bindAddr?: string | null;
  upstreamAddr?: string | null;
  queriesTotal: number;
  blockedTotal: number;
  forwardedTotal: number;
  detail: string;
};

export type TrackerDnsStatus = {
  enabled: boolean;
  mode: DnsEngineMode;
  listName: string;
  listVersion: number;
  entryCount: number;
  signatureVerified: boolean;
  systemDnsOverride: boolean;
  detail: string;
  filter?: DnsFilterRuntimeStatus | null;
  guidedSteps?: string[];
  hostsPreviewLines?: number;
  hostsLiveGate?: boolean;
  hostsRequiresElevation?: boolean;
  systemResolverOwned?: boolean;
  resolverLiveGate?: boolean;
  resolverRequiresElevation?: boolean;
  filterReadyForSystem?: boolean;
};

export type HostsSinkholePlan = {
  block: string;
  hostsPath: string;
  alreadyApplied: boolean;
  domainLines: number;
  detail: string;
  requiresElevation: boolean;
  liveGateEnabled: boolean;
  liveGateEnv: string;
};

export type HostsSinkholeApplyResult = {
  applied: boolean;
  systemDnsOverride: boolean;
  requiresElevation: boolean;
  hostsPath: string;
  backupPath?: string | null;
  detail: string;
  lifecycle: string;
  platform: string;
};

export type SystemResolverPlan = {
  platform: string;
  serviceOrIface: string;
  currentServers: string[];
  targetServer: string;
  filterBindAddr: string;
  filterReadyForSystem: boolean;
  alreadyPointed: boolean;
  guidedSteps: string[];
  detail: string;
  requiresElevation: boolean;
  liveGateEnabled: boolean;
  liveGateEnv: string;
};

export type SystemResolverApplyResult = {
  applied: boolean;
  systemResolverOwned: boolean;
  requiresElevation: boolean;
  serviceOrIface: string;
  currentServers: string[];
  detail: string;
  lifecycle: string;
  platform: string;
};

const manifest = manifestJson as BlocklistManifest;

function normalizeDomain(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

const domainSet = new Set(manifest.entries.map((entry) => normalizeDomain(entry.domain)));

type TauriInvoke = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

function getInvoke(): TauriInvoke | null {
  const candidate = (
    window as Window & {
      __TAURI_INTERNALS__?: { invoke?: TauriInvoke };
    }
  ).__TAURI_INTERNALS__?.invoke;
  return candidate ?? null;
}

export function getEmbeddedManifest(): BlocklistManifest {
  return manifest;
}

export function isBlockedDomain(host: string): boolean {
  let current = normalizeDomain(host);
  for (;;) {
    if (domainSet.has(current)) {
      return true;
    }
    const dot = current.indexOf(".");
    if (dot < 0) {
      return false;
    }
    const rest = current.slice(dot + 1);
    if (!rest.includes(".")) {
      return false;
    }
    current = rest;
  }
}

export function getTrackerDnsStatus(enabled: boolean): TrackerDnsStatus {
  return {
    enabled,
    mode: enabled ? "stub" : "guided",
    listName: manifest.name,
    listVersion: manifest.version,
    entryCount: manifest.entries.length,
    signatureVerified: false,
    systemDnsOverride: false,
    detail: enabled
      ? "Open the native app and start the local DNS filter for real blocking. Vite preview only does stub lookups."
      : "Tracker DNS is off.",
    guidedSteps: enabled
      ? [
          "In the Tauri app, click Start local filter to listen on 127.0.0.1:5353.",
          "Point a resolver or browser profile at that address for sinkholing.",
          "Disable browser DoH so queries are not encrypted past the filter.",
        ]
      : [],
    hostsPreviewLines: manifest.entries.length * 2,
    systemResolverOwned: false,
    resolverLiveGate: false,
    resolverRequiresElevation: true,
    filterReadyForSystem: false,
  };
}

export async function fetchTrackerDnsStatus(
  enabled: boolean,
): Promise<TrackerDnsStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    return getTrackerDnsStatus(enabled);
  }
  const raw = await invoke<{
    enabled: boolean;
    mode: string;
    listName: string;
    listVersion: number;
    entryCount: number;
    signatureVerified: boolean;
    systemDnsOverride: boolean;
    detail: string;
    filter?: DnsFilterRuntimeStatus | null;
    guidedSteps?: string[];
    hostsPreviewLines?: number;
  }>("tracker_dns_status", { enabled });
  return {
    ...raw,
    mode: normalizeMode(raw.mode),
  };
}

export async function startTrackerDnsFilter(
  preferSystemPort = false,
): Promise<TrackerDnsStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Local DNS filter requires the native Tauri app.");
  }
  const raw = await invoke<{
    enabled: boolean;
    mode: string;
    listName: string;
    listVersion: number;
    entryCount: number;
    signatureVerified: boolean;
    systemDnsOverride: boolean;
    detail: string;
    filter?: DnsFilterRuntimeStatus | null;
    guidedSteps?: string[];
    hostsPreviewLines?: number;
  }>("tracker_dns_start_filter", { preferSystemPort });
  return { ...raw, mode: normalizeMode(raw.mode) };
}

export async function stopTrackerDnsFilter(): Promise<TrackerDnsStatus> {
  const invoke = getInvoke();
  if (!invoke) {
    return getTrackerDnsStatus(false);
  }
  const raw = await invoke<{
    enabled: boolean;
    mode: string;
    listName: string;
    listVersion: number;
    entryCount: number;
    signatureVerified: boolean;
    systemDnsOverride: boolean;
    detail: string;
    filter?: DnsFilterRuntimeStatus | null;
    guidedSteps?: string[];
    hostsPreviewLines?: number;
  }>("tracker_dns_stop_filter");
  return { ...raw, mode: normalizeMode(raw.mode) };
}

export async function fetchHostsSinkholePlan(): Promise<HostsSinkholePlan> {
  const invoke = getInvoke();
  if (!invoke) {
    return {
      block: [
        "# BEGIN Meta Data Mask Tracker DNS",
        "# Preview only — open the native app for the full plan.",
        ...manifest.entries.slice(0, 5).flatMap((entry) => [
          `0.0.0.0 ${entry.domain}`,
          `:: ${entry.domain}`,
        ]),
        "# END Meta Data Mask Tracker DNS",
        "",
      ].join("\n"),
      hostsPath: "/etc/hosts",
      alreadyApplied: false,
      domainLines: Math.min(manifest.entries.length, 5) * 2,
      detail:
        "Vite preview only. Open the native app to plan/apply a consented hosts sinkhole.",
      requiresElevation: true,
      liveGateEnabled: false,
      liveGateEnv: "MDM_HELPER_ALLOW_LIVE_HOSTS",
    };
  }
  return invoke<HostsSinkholePlan>("tracker_dns_hosts_plan");
}

export async function applyHostsSinkhole(
  userConsent: boolean,
): Promise<HostsSinkholeApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error("Hosts apply requires the native Tauri app and elevated helper.");
  }
  return invoke<HostsSinkholeApplyResult>("tracker_dns_hosts_apply", {
    userConsent,
  });
}

export async function rollbackHostsSinkhole(
  userConsent: boolean,
): Promise<HostsSinkholeApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error(
      "Hosts rollback requires the native Tauri app and elevated helper.",
    );
  }
  return invoke<HostsSinkholeApplyResult>("tracker_dns_hosts_rollback", {
    userConsent,
  });
}

export async function fetchSystemResolverPlan(): Promise<SystemResolverPlan> {
  const invoke = getInvoke();
  if (!invoke) {
    return {
      platform: "preview",
      serviceOrIface: "n/a",
      currentServers: [],
      targetServer: "127.0.0.1",
      filterBindAddr: "127.0.0.1:5353",
      filterReadyForSystem: false,
      alreadyPointed: false,
      guidedSteps: [
        "Open the native app to plan OS DNS → 127.0.0.1 (port 53).",
        "Filter must listen on 127.0.0.1:53 before system-wide ownership is claimed.",
      ],
      detail:
        "Vite preview only. Native app plans/applies consented system resolver changes.",
      requiresElevation: true,
      liveGateEnabled: false,
      liveGateEnv: "MDM_HELPER_ALLOW_LIVE_RESOLVER",
    };
  }
  return invoke<SystemResolverPlan>("tracker_dns_resolver_plan");
}

export async function applySystemResolver(
  userConsent: boolean,
): Promise<SystemResolverApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error(
      "System resolver apply requires the native Tauri app and elevated helper.",
    );
  }
  return invoke<SystemResolverApplyResult>("tracker_dns_resolver_apply", {
    userConsent,
  });
}

export async function rollbackSystemResolver(
  userConsent: boolean,
): Promise<SystemResolverApplyResult> {
  const invoke = getInvoke();
  if (!invoke) {
    throw new Error(
      "System resolver rollback requires the native Tauri app and elevated helper.",
    );
  }
  return invoke<SystemResolverApplyResult>("tracker_dns_resolver_rollback", {
    userConsent,
  });
}

export function lookupDomain(host: string): {
  host: string;
  blocked: boolean;
  matched?: string;
} {
  const normalized = normalizeDomain(host);
  let current = normalized;
  for (;;) {
    if (domainSet.has(current)) {
      return { host: normalized, blocked: true, matched: current };
    }
    const dot = current.indexOf(".");
    if (dot < 0) {
      return { host: normalized, blocked: false };
    }
    const rest = current.slice(dot + 1);
    if (!rest.includes(".")) {
      return { host: normalized, blocked: false };
    }
    current = rest;
  }
}

function normalizeMode(mode: string): DnsEngineMode {
  switch (mode) {
    case "stub":
    case "local_proxy":
    case "guided":
    case "system_pending":
      return mode;
    default:
      return "guided";
  }
}
