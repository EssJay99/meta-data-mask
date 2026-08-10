export type CompanionInstallState =
  | "missing"
  | "installed"
  | "pending_bridge";

export type CompanionStatus = {
  state: CompanionInstallState;
  version?: string;
  detail: string;
  updatedAt?: number;
};

const STORAGE_KEY = "mdm.companion.status.v1";

export function loadCompanionStatus(): CompanionStatus {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return {
        state: "missing",
        detail:
          "Companion not detected. Native messaging bridge is pending — mark installed after loading the extension, or leave missing.",
      };
    }
    return JSON.parse(raw) as CompanionStatus;
  } catch {
    return {
      state: "missing",
      detail: "Companion status could not be read.",
    };
  }
}

export function saveCompanionStatus(status: CompanionStatus): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(status));
}

export function markCompanionInstalled(version = "0.1.0"): CompanionStatus {
  const status: CompanionStatus = {
    state: "installed",
    version,
    updatedAt: Date.now(),
    detail:
      "Marked installed locally. Automatic desktop↔extension bridging waits on native messaging.",
  };
  saveCompanionStatus(status);
  return status;
}

export function markCompanionMissing(): CompanionStatus {
  const status: CompanionStatus = {
    state: "missing",
    updatedAt: Date.now(),
    detail: "Companion marked missing. Share Check will treat browser shielding as pending.",
  };
  saveCompanionStatus(status);
  return status;
}

export function companionShieldState(
  status: CompanionStatus,
): "protected" | "attention" | "unknown" {
  switch (status.state) {
    case "installed":
      return "protected";
    case "pending_bridge":
      return "attention";
    case "missing":
      return "unknown";
    default: {
      const _exhaustive: never = status.state;
      return _exhaustive;
    }
  }
}
