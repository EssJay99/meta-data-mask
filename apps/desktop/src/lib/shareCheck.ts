export type CoverageMode = "product" | "companion" | "guided" | "ecosystem" | "limit";

export type ShareItemState = "todo" | "done" | "blocked" | "na";

export type ShareCheckItem = {
  id: string;
  title: string;
  detail: string;
  coverage: CoverageMode;
  autoHint?: "file" | "leak" | "tracker" | "companion" | "sync";
};

export type ShareCheckSnapshot = {
  fileState: "protected" | "attention" | "unknown";
  leakState: "protected" | "attention" | "unknown";
  trackerState: "protected" | "attention" | "unknown";
  vpnLikely: boolean;
  companionInstalled: boolean;
};

export type ShareCheckReport = {
  items: ShareCheckItem[];
  completions: Record<string, ShareItemState>;
  overall: "ready" | "attention" | "unknown";
  readyCount: number;
  total: number;
};

const STORAGE_KEY = "mdm.shareCheck.completions.v1";

export const SHARE_CHECK_ITEMS: ShareCheckItem[] = [
  {
    id: "scrub-files",
    title: "Scrub files before sharing",
    detail:
      "Run File Scrub on photos/docs so GPS, authors, and device serials are not attached.",
    coverage: "product",
    autoHint: "file",
  },
  {
    id: "leak-vpn",
    title: "Confirm leak / VPN posture",
    detail:
      "Run Leak Guard. Any VPN (ours or third-party) is fine — Mask stays VPN-agnostic.",
    coverage: "product",
    autoHint: "leak",
  },
  {
    id: "tracker-dns",
    title: "Tracker DNS awareness",
    detail:
      "Start the local DNS filter (127.0.0.1:5353) for real sinkholing. System-wide DNS/hosts apply stays guided until you consent to elevation.",
    coverage: "guided",
    autoHint: "tracker",
  },
  {
    id: "companion",
    title: "Browser companion active",
    detail:
      "Load the MV3 companion for in-browser tracker blocking and link cleaning. Desktop auto-detect waits on native messaging — mark installed in Protection when loaded.",
    coverage: "companion",
    autoHint: "companion",
  },
  {
    id: "sync-folders",
    title: "Watch sync folders",
    detail:
      "Cloud sync (iCloud/OneDrive/Drive) can re-upload unscrubbed originals. Scrub first, or exclude share staging folders.",
    coverage: "guided",
    autoHint: "sync",
  },
  {
    id: "filenames",
    title: "Neutralize filenames / paths",
    detail:
      "Rename exports that contain your name, client, location, or project codes before upload.",
    coverage: "guided",
  },
  {
    id: "recipient",
    title: "Recipient & platform identity",
    detail:
      "The receiving service still sees your account. Prefer aliases and avoid social login when possible.",
    coverage: "limit",
  },
];

export function loadShareCompletions(): Record<string, ShareItemState> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, ShareItemState>) : {};
  } catch {
    return {};
  }
}

export function saveShareCompletions(
  completions: Record<string, ShareItemState>,
): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(completions));
}

export function suggestedState(
  item: ShareCheckItem,
  snapshot: ShareCheckSnapshot,
): ShareItemState | null {
  switch (item.autoHint) {
    case "file":
      return snapshot.fileState === "protected" ? "done" : null;
    case "leak":
      if (snapshot.leakState === "protected" || snapshot.vpnLikely) {
        return "done";
      }
      if (snapshot.leakState === "attention") {
        return "blocked";
      }
      return null;
    case "tracker":
      return snapshot.trackerState === "attention" ||
        snapshot.trackerState === "protected"
        ? "done"
        : null;
    case "companion":
      return snapshot.companionInstalled ? "done" : "todo";
    case "sync":
      return null;
    default:
      return null;
  }
}

export function buildShareCheckReport(
  snapshot: ShareCheckSnapshot,
  completions: Record<string, ShareItemState> = loadShareCompletions(),
): ShareCheckReport {
  const merged: Record<string, ShareItemState> = { ...completions };
  for (const item of SHARE_CHECK_ITEMS) {
    if (!merged[item.id]) {
      const suggested = suggestedState(item, snapshot);
      if (suggested) {
        merged[item.id] = suggested;
      }
    }
  }

  const actionable = SHARE_CHECK_ITEMS.filter(
    (item) => (merged[item.id] ?? "todo") !== "na",
  );
  const readyCount = actionable.filter((item) => {
    const state = merged[item.id] ?? "todo";
    return state === "done";
  }).length;
  const hasBlocked = actionable.some(
    (item) => (merged[item.id] ?? "todo") === "blocked",
  );
  const hasTodo = actionable.some(
    (item) => (merged[item.id] ?? "todo") === "todo",
  );

  let overall: ShareCheckReport["overall"] = "unknown";
  if (readyCount === 0 && hasTodo) {
    overall = "unknown";
  } else if (hasBlocked || hasTodo) {
    overall = "attention";
  } else if (readyCount === actionable.length) {
    overall = "ready";
  }

  return {
    items: SHARE_CHECK_ITEMS,
    completions: merged,
    overall,
    readyCount,
    total: actionable.length,
  };
}
