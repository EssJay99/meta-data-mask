export type SensorKind = "camera" | "microphone" | "geolocation";

export type SensorState =
  | "granted"
  | "denied"
  | "prompt"
  | "unavailable"
  | "unknown";

export type SensorFinding = {
  id: SensorKind;
  title: string;
  state: SensorState;
  detail: string;
  settingsUrl?: string;
  settingsLabel?: string;
};

export type SensorAuditReport = {
  findings: SensorFinding[];
  platform: string;
  overall: "protected" | "attention" | "unknown";
};

type PlatformHints = {
  id: string;
  cameraUrl?: string;
  microphoneUrl?: string;
  locationUrl?: string;
};

function detectPlatform(): PlatformHints {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("mac")) {
    return {
      id: "macos",
      cameraUrl:
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera",
      microphoneUrl:
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone",
      locationUrl:
        "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices",
    };
  }
  if (ua.includes("windows")) {
    return {
      id: "windows",
      cameraUrl: "ms-settings:privacy-webcam",
      microphoneUrl: "ms-settings:privacy-microphone",
      locationUrl: "ms-settings:privacy-location",
    };
  }
  if (ua.includes("linux")) {
    return {
      id: "linux",
    };
  }
  return { id: "unknown" };
}

async function queryPermission(
  name: PermissionName | "camera" | "microphone",
): Promise<PermissionState | "unsupported"> {
  if (!navigator.permissions?.query) {
    return "unsupported";
  }
  try {
    const result = await navigator.permissions.query({
      name: name as PermissionName,
    });
    return result.state;
  } catch {
    return "unsupported";
  }
}

function mapPermission(state: PermissionState | "unsupported"): SensorState {
  switch (state) {
    case "granted":
      return "granted";
    case "denied":
      return "denied";
    case "prompt":
      return "prompt";
    case "unsupported":
      return "unavailable";
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

export async function auditSensors(): Promise<SensorAuditReport> {
  const platform = detectPlatform();
  const cameraPerm = mapPermission(await queryPermission("camera"));
  const micPerm = mapPermission(await queryPermission("microphone"));
  const geoPerm = mapPermission(await queryPermission("geolocation"));

  let cameraState = cameraPerm;
  let micState = micPerm;

  if (cameraState === "unavailable" || micState === "unavailable") {
    try {
      const devices = await navigator.mediaDevices?.enumerateDevices?.();
      if (devices) {
        const video = devices.some((device) => device.kind === "videoinput");
        const audio = devices.some((device) => device.kind === "audioinput");
        const labeled = devices.some((device) => Boolean(device.label));
        if (cameraState === "unavailable") {
          cameraState = video
            ? labeled
              ? "granted"
              : "prompt"
            : "unavailable";
        }
        if (micState === "unavailable") {
          micState = audio
            ? labeled
              ? "granted"
              : "prompt"
            : "unavailable";
        }
      }
    } catch {
      // keep prior states
    }
  }

  const findings: SensorFinding[] = [
    {
      id: "camera",
      title: "Camera",
      state: cameraState,
      detail: detailFor("camera", cameraState, platform.id),
      settingsUrl: platform.cameraUrl,
      settingsLabel: settingsLabel(platform.id, "Camera"),
    },
    {
      id: "microphone",
      title: "Microphone",
      state: micState,
      detail: detailFor("microphone", micState, platform.id),
      settingsUrl: platform.microphoneUrl,
      settingsLabel: settingsLabel(platform.id, "Microphone"),
    },
    {
      id: "geolocation",
      title: "Location",
      state: geoPerm,
      detail: detailFor("geolocation", geoPerm, platform.id),
      settingsUrl: platform.locationUrl,
      settingsLabel: settingsLabel(platform.id, "Location"),
    },
  ];

  const overall = summarize(findings);
  return { findings, platform: platform.id, overall };
}

function detailFor(kind: SensorKind, state: SensorState, platform: string): string {
  switch (state) {
    case "granted":
      return `${label(kind)} access appears granted. Review which apps can use it and revoke what you do not need.`;
    case "denied":
      return `${label(kind)} access is denied in this context. Prefer denying by default for browsers and apps.`;
    case "prompt":
      return `${label(kind)} will ask on first use. Keep prompts off until you intentionally need the sensor.`;
    case "unavailable":
      return platform === "linux"
        ? `${label(kind)} cannot be queried here. Use your desktop portal / Flatpak / app permissions settings.`
        : `${label(kind)} cannot be queried from this app context. Use the OS privacy settings link.`;
    case "unknown":
      return `${label(kind)} state is unknown.`;
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

function label(kind: SensorKind): string {
  switch (kind) {
    case "camera":
      return "Camera";
    case "microphone":
      return "Microphone";
    case "geolocation":
      return "Location";
    default: {
      const _exhaustive: never = kind;
      return _exhaustive;
    }
  }
}

function settingsLabel(platform: string, sensor: string): string | undefined {
  if (platform === "macos") {
    return `Open macOS ${sensor} privacy`;
  }
  if (platform === "windows") {
    return `Open Windows ${sensor} privacy`;
  }
  return undefined;
}

function summarize(
  findings: SensorFinding[],
): SensorAuditReport["overall"] {
  if (findings.some((finding) => finding.state === "granted")) {
    return "attention";
  }
  if (
    findings.every(
      (finding) =>
        finding.state === "denied" || finding.state === "prompt",
    )
  ) {
    return "protected";
  }
  if (findings.every((finding) => finding.state === "unavailable")) {
    return "attention";
  }
  return "unknown";
}
