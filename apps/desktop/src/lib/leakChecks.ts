export type LeakSeverity = "ok" | "attention" | "unknown";

export type LeakFinding = {
  id: string;
  title: string;
  severity: LeakSeverity;
  detail: string;
};

export type LeakReport = {
  findings: LeakFinding[];
  vpnInterfaceSuspected: boolean;
};

export async function runBrowserLeakChecks(): Promise<LeakReport> {
  const findings: LeakFinding[] = [];
  const webrtc = await inspectWebRtc();
  findings.push(webrtc);

  findings.push({
    id: "public_ip",
    title: "Public IP check",
    severity: "unknown",
    detail:
      "Public IP verification waits for a Meta Data Mask controlled endpoint so we never send identity probes to third parties.",
  });

  findings.push({
    id: "dns",
    title: "DNS resolvers",
    severity: "unknown",
    detail:
      "Open the native Tauri app for local resolver inspection (scutil / resolv.conf / Windows DNS client).",
  });

  findings.push({
    id: "local_filter",
    title: "Local DNS filter",
    severity: "unknown",
    detail:
      "Start Tracker DNS → local filter in the native app to sinkhole trackers on 127.0.0.1:5353.",
  });

  return {
    findings,
    vpnInterfaceSuspected: false,
  };
}

async function inspectWebRtc(): Promise<LeakFinding> {
  if (typeof RTCPeerConnection === "undefined") {
    return {
      id: "webrtc",
      title: "WebRTC",
      severity: "unknown",
      detail: "WebRTC is unavailable in this environment.",
    };
  }

  const pc = new RTCPeerConnection({ iceServers: [] });
  try {
    pc.createDataChannel("mdm-leak-probe");
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);

    const candidates = await collectCandidates(pc, 1200);
    const hostCandidates = candidates.filter((line) => line.includes(" typ host"));
    const hasIpv6 = hostCandidates.some((line) => /:[0-9a-f]*:/.test(line.toLowerCase()));

    if (hostCandidates.length === 0) {
      return {
        id: "webrtc",
        title: "WebRTC",
        severity: "ok",
        detail: "No host ICE candidates were exposed during a local-only probe.",
      };
    }

    return {
      id: "webrtc",
      title: "WebRTC",
      severity: "attention",
      detail: hasIpv6
        ? `WebRTC exposed ${hostCandidates.length} host candidate(s), including IPv6. Browsers may leak local addresses.`
        : `WebRTC exposed ${hostCandidates.length} host candidate(s). Use a hardened browser or extension companion.`,
    };
  } catch (error) {
    return {
      id: "webrtc",
      title: "WebRTC",
      severity: "unknown",
      detail:
        error instanceof Error
          ? `WebRTC probe failed: ${error.message}`
          : "WebRTC probe failed.",
    };
  } finally {
    pc.close();
  }
}

function collectCandidates(
  pc: RTCPeerConnection,
  timeoutMs: number,
): Promise<string[]> {
  return new Promise((resolve) => {
    const candidates: string[] = [];
    const finish = () => {
      pc.onicecandidate = null;
      resolve(candidates);
    };

    const timer = window.setTimeout(finish, timeoutMs);
    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        window.clearTimeout(timer);
        finish();
        return;
      }
      if (event.candidate.candidate) {
        candidates.push(event.candidate.candidate);
      }
    };
  });
}
