import manifestJson from "../data/blocklist.v1.json";

export type BlocklistCategory =
  | "analytics"
  | "advertising"
  | "telemetry"
  | "fingerprinting"
  | "malicious"
  | "other";

export type DnsEngineMode = "stub" | "guided" | "system_pending";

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

export type TrackerDnsStatus = {
  enabled: boolean;
  mode: DnsEngineMode;
  listName: string;
  listVersion: number;
  entryCount: number;
  signatureVerified: boolean;
  systemDnsOverride: boolean;
  detail: string;
};

const manifest = manifestJson as BlocklistManifest;

function normalizeDomain(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

const domainSet = new Set(manifest.entries.map((entry) => normalizeDomain(entry.domain)));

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
      ? "Local blocklist is loaded for stub lookups. System DNS override is not active yet (guided / pending privileged helper)."
      : "Tracker DNS is off. Enabling loads the curated list without changing machine-wide DNS.",
  };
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
