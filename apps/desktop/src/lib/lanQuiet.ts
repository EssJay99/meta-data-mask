export type LanProtocol = "mdns" | "llmnr" | "netbios" | "ws_discovery" | "sharing";

export type LanStepState = "todo" | "done" | "skipped" | "unavailable";

export type LanQuietStep = {
  id: string;
  protocol: LanProtocol;
  title: string;
  detail: string;
  riskIfIgnored: string;
  reversible: boolean;
  settingsHint?: string;
  settingsUrl?: string;
};

export type LanQuietReport = {
  platform: string;
  steps: LanQuietStep[];
  completions: Record<string, LanStepState>;
  overall: "protected" | "attention" | "unknown";
  detail: string;
};

type PlatformId = "macos" | "windows" | "linux" | "unknown";

function detectPlatform(): PlatformId {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("mac")) {
    return "macos";
  }
  if (ua.includes("windows")) {
    return "windows";
  }
  if (ua.includes("linux")) {
    return "linux";
  }
  return "unknown";
}

function stepsFor(platform: PlatformId): LanQuietStep[] {
  switch (platform) {
    case "macos":
      return [
        {
          id: "macos-firewall-stealth",
          protocol: "mdns",
          title: "Enable Firewall Stealth Mode",
          detail:
            "Stealth Mode reduces unsolicited LAN probes. It does not disable Bonjour for apps you already use.",
          riskIfIgnored: "Your Mac may answer discovery probes on the local network.",
          reversible: true,
          settingsHint: "System Settings → Network → Firewall → Options → Stealth Mode",
          settingsUrl: "x-apple.systempreferences:com.apple.preference.security?Firewall",
        },
        {
          id: "macos-airdrop",
          protocol: "sharing",
          title: "Limit AirDrop / AirPlay receiver",
          detail:
            "Set AirDrop to Contacts Only or Receiving Off when you are not sharing. Turn off AirPlay Receiver if unused.",
          riskIfIgnored: "Nearby devices can discover and interrupt you with share prompts.",
          reversible: true,
          settingsHint: "Control Center → AirDrop; System Settings → General → AirDrop & Handoff",
        },
        {
          id: "macos-sharing",
          protocol: "sharing",
          title: "Disable unused Sharing services",
          detail:
            "Turn off File Sharing, Media Sharing, Printer Sharing, and Remote Login unless you need them.",
          riskIfIgnored: "Advertised shares reveal hostname and open LAN attack surface.",
          reversible: true,
          settingsHint: "System Settings → General → Sharing",
          settingsUrl: "x-apple.systempreferences:com.apple.preferences.sharing",
        },
        {
          id: "macos-bonjour-note",
          protocol: "mdns",
          title: "Understand Bonjour / mDNS",
          detail:
            "macOS relies on Bonjour. Mask will not kill mDNS globally (that breaks printers and continuity). Prefer Stealth Mode + unused sharing off.",
          riskIfIgnored: "Full mDNS disable is unsafe for most users; guided hardening is intentional.",
          reversible: true,
        },
      ];
    case "windows":
      return [
        {
          id: "windows-network-discovery",
          protocol: "mdns",
          title: "Turn off Network Discovery on public profiles",
          detail:
            "In Advanced sharing settings, disable network discovery for Public. Keep Private only on trusted home LANs.",
          riskIfIgnored: "Windows may advertise this PC to every network you join.",
          reversible: true,
          settingsHint: "Settings → Network & internet → Advanced network settings → Advanced sharing settings",
          settingsUrl: "ms-settings:network-advancedsettings",
        },
        {
          id: "windows-llmnr",
          protocol: "llmnr",
          title: "Disable LLMNR (guided)",
          detail:
            "LLMNR answers name queries on the LAN and can be abused for spoofing. Disable via Group Policy or registry when you can use normal DNS.",
          riskIfIgnored: "Name poisoning / credential relay risk on hostile LANs.",
          reversible: true,
          settingsHint:
            "gpedit: Computer Config → Admin Templates → Network → DNS Client → Turn off multicast name resolution",
        },
        {
          id: "windows-netbios",
          protocol: "netbios",
          title: "Disable NetBIOS over TCP/IP",
          detail:
            "On each Ethernet/Wi‑Fi adapter → IPv4 → Advanced → WINS → Disable NetBIOS over TCP/IP (unless legacy shares require it).",
          riskIfIgnored: "Legacy name broadcasts expose the host on local segments.",
          reversible: true,
          settingsHint: "Adapter properties → IPv4 → Advanced → WINS",
        },
        {
          id: "windows-wsd",
          protocol: "ws_discovery",
          title: "Reduce Function Discovery / WSD if unused",
          detail:
            "Stop or disable Function Discovery Resource Publication when you do not need device discovery.",
          riskIfIgnored: "Services may publish device metadata on the LAN.",
          reversible: true,
          settingsHint: "services.msc → Function Discovery Resource Publication",
        },
      ];
    case "linux":
      return [
        {
          id: "linux-avahi",
          protocol: "mdns",
          title: "Disable or limit Avahi if unused",
          detail:
            "If you do not need .local discovery, stop/disable avahi-daemon. Prefer packages that do not pull Avahi for printers you never use.",
          riskIfIgnored: "mDNS announcements reveal hostname and services.",
          reversible: true,
          settingsHint: "systemctl disable --now avahi-daemon.service (review before applying)",
        },
        {
          id: "linux-resolved-mdns",
          protocol: "mdns",
          title: "Set systemd-resolved MulticastDNS=no",
          detail:
            "In /etc/systemd/resolved.conf set MulticastDNS=no and LLMNR=no when you rely on unicast DNS only.",
          riskIfIgnored: "resolved may still speak mDNS/LLMNR on LAN interfaces.",
          reversible: true,
          settingsHint: "edit resolved.conf → systemctl restart systemd-resolved",
        },
        {
          id: "linux-firewall",
          protocol: "sharing",
          title: "Default-deny inbound on untrusted networks",
          detail:
            "Use firewalld/nftables/ufw to block unsolicited inbound LAN traffic when roaming.",
          riskIfIgnored: "Open ports plus discovery makes lateral scanning easier.",
          reversible: true,
        },
      ];
    case "unknown":
      return [
        {
          id: "generic-discovery",
          protocol: "mdns",
          title: "Disable multicast discovery when unused",
          detail:
            "Turn off mDNS/Bonjour/Avahi/LLMNR-style discovery unless a device you trust requires it.",
          riskIfIgnored: "Local peers can enumerate your hostname and services.",
          reversible: true,
        },
        {
          id: "generic-shares",
          protocol: "sharing",
          title: "Disable unused file/media/printer sharing",
          detail: "Only enable LAN shares on trusted networks for the time you need them.",
          riskIfIgnored: "Shares advertise identity and increase exposure.",
          reversible: true,
        },
      ];
    default: {
      const _exhaustive: never = platform;
      return _exhaustive;
    }
  }
}

const STORAGE_KEY = "mdm.lanQuiet.completions.v1";

export function loadCompletions(): Record<string, LanStepState> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as Record<string, LanStepState>;
    return parsed;
  } catch {
    return {};
  }
}

export function saveCompletions(completions: Record<string, LanStepState>): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(completions));
}

export function buildLanQuietReport(
  completions: Record<string, LanStepState> = loadCompletions(),
): LanQuietReport {
  const platform = detectPlatform();
  const steps = stepsFor(platform);
  const overall = summarize(steps, completions);
  return {
    platform,
    steps,
    completions,
    overall,
    detail: detailFor(overall, platform),
  };
}

function summarize(
  steps: LanQuietStep[],
  completions: Record<string, LanStepState>,
): LanQuietReport["overall"] {
  if (steps.length === 0) {
    return "unknown";
  }
  const states = steps.map((step) => completions[step.id] ?? "todo");
  if (states.every((state) => state === "todo")) {
    return "unknown";
  }
  const actionable = states.filter((state) => state !== "unavailable");
  if (actionable.length === 0) {
    return "unknown";
  }
  if (actionable.every((state) => state === "done" || state === "skipped")) {
    return "protected";
  }
  return "attention";
}

function detailFor(overall: LanQuietReport["overall"], platform: string): string {
  switch (overall) {
    case "protected":
      return `Guided LAN Quiet steps are marked complete for ${platform}. Re-check after OS updates or when joining new networks.`;
    case "attention":
      return `Some LAN discovery hardening steps are still open on ${platform}. Mask does not force system changes without elevation.`;
    case "unknown":
      return `LAN Quiet has not been reviewed yet on ${platform}. Discovery protocols are often on by default.`;
    default: {
      const _exhaustive: never = overall;
      return _exhaustive;
    }
  }
}
