export type CoverageMode = "product" | "companion" | "guided" | "ecosystem" | "limit";

export type CoachStepState = "todo" | "done" | "skipped";

export type CoachTopic =
  | "accounts"
  | "email"
  | "social_login"
  | "messengers"
  | "brokers"
  | "travel"
  | "encryption";

export type CoachStep = {
  id: string;
  topic: CoachTopic;
  title: string;
  detail: string;
  coverage: CoverageMode;
  ecosystemHint?: string;
};

export type CoachReport = {
  steps: CoachStep[];
  completions: Record<string, CoachStepState>;
  overall: "protected" | "attention" | "unknown";
  doneCount: number;
  total: number;
};

const STORAGE_KEY = "mdm.identityCoach.completions.v1";

export const IDENTITY_COACH_STEPS: CoachStep[] = [
  {
    id: "password-manager",
    topic: "accounts",
    title: "Use a password manager",
    detail:
      "Unique passwords defeat credential stuffing. Prefer an audited manager you control.",
    coverage: "ecosystem",
    ecosystemHint: "Bitwarden, 1Password, KeePassXC, or your audited choice",
  },
  {
    id: "email-aliases",
    topic: "email",
    title: "Separate email aliases by context",
    detail:
      "Do not use one lifelong address for every signup. Aliases limit broker and breach correlation.",
    coverage: "ecosystem",
    ecosystemHint: "SimpleLogin, Addy, iCloud Hide My Email, or provider aliases",
  },
  {
    id: "avoid-social-login",
    topic: "social_login",
    title: "Avoid social login when possible",
    detail:
      "Sign in with Google/Apple/Facebook links graphs across services. Prefer email + manager.",
    coverage: "guided",
  },
  {
    id: "recovery-hardening",
    topic: "accounts",
    title: "Harden account recovery",
    detail:
      "Review recovery email/phone. Prefer app-based or hardware 2FA over SMS when available.",
    coverage: "guided",
  },
  {
    id: "messengers",
    topic: "messengers",
    title: "Prefer private messengers for sensitive chat",
    detail:
      "Default SMS and many social DMs leak metadata. Use E2EE messengers for private conversations.",
    coverage: "ecosystem",
    ecosystemHint: "Signal or similarly audited E2EE apps",
  },
  {
    id: "broker-optouts",
    topic: "brokers",
    title: "Start data-broker opt-outs",
    detail:
      "People-search sites republish dossiers. Opt-out lists change often; treat this as ongoing guided work.",
    coverage: "guided",
    ecosystemHint: "Use reputable opt-out directories; Mask ships checklist stubs only for now",
  },
  {
    id: "broker-stub-spokeo",
    topic: "brokers",
    title: "Broker stub: people-search review",
    detail:
      "Search your name on major people-search sites and file their published opt-out forms. Mask does not automate this yet.",
    coverage: "ecosystem",
  },
  {
    id: "full-disk-encryption",
    topic: "encryption",
    title: "Confirm full-disk encryption",
    detail:
      "FileVault / BitLocker / LUKS protect data at rest if the device is lost or seized while powered off.",
    coverage: "guided",
  },
  {
    id: "travel-mode",
    topic: "travel",
    title: "Travel / border checklist",
    detail:
      "Power down before crossings when you can, carry minimal accounts, and know device encryption limits under coercion.",
    coverage: "limit",
  },
  {
    id: "ai-paste",
    topic: "accounts",
    title: "Do not paste secrets into AI tools",
    detail:
      "Prompts may be retained or used for training. Keep credentials, private keys, and dossiers out of chatbots.",
    coverage: "guided",
  },
];

export function loadCoachCompletions(): Record<string, CoachStepState> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, CoachStepState>) : {};
  } catch {
    return {};
  }
}

export function saveCoachCompletions(
  completions: Record<string, CoachStepState>,
): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(completions));
}

export function buildCoachReport(
  completions: Record<string, CoachStepState> = loadCoachCompletions(),
): CoachReport {
  const total = IDENTITY_COACH_STEPS.length;
  const doneCount = IDENTITY_COACH_STEPS.filter((step) => {
    const state = completions[step.id] ?? "todo";
    return state === "done" || state === "skipped";
  }).length;

  let overall: CoachReport["overall"] = "unknown";
  if (doneCount === 0) {
    overall = "unknown";
  } else if (doneCount === total) {
    overall = "protected";
  } else {
    overall = "attention";
  }

  return {
    steps: IDENTITY_COACH_STEPS,
    completions,
    overall,
    doneCount,
    total,
  };
}

export function coverageLabel(mode: CoverageMode): string {
  switch (mode) {
    case "product":
      return "P · Product";
    case "companion":
      return "C · Companion";
    case "guided":
      return "G · Guided";
    case "ecosystem":
      return "E · Ecosystem";
    case "limit":
      return "L · Limit";
    default: {
      const _exhaustive: never = mode;
      return _exhaustive;
    }
  }
}
