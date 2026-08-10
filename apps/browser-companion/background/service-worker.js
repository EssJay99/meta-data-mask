const DEFAULT_SETTINGS = {
  blockTrackers: true,
  cleanLinks: true,
  fingerprintResistance: false,
  pixelHints: true,
  version: "0.1.0",
};

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(DEFAULT_SETTINGS);
  await chrome.storage.local.set({ ...DEFAULT_SETTINGS, ...current });
  await chrome.storage.local.set({
    companionPing: {
      installed: true,
      version: DEFAULT_SETTINGS.version,
      updatedAt: Date.now(),
      bridge: "storage-only",
    },
  });
  await pingNativeHost();
});

chrome.runtime.onStartup.addListener(() => {
  void pingNativeHost();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "get-settings") {
    chrome.storage.local.get(DEFAULT_SETTINGS).then(sendResponse);
    return true;
  }
  if (message?.type === "set-settings") {
    chrome.storage.local.set(message.settings).then(async () => {
      await pingNativeHost();
      sendResponse({ ok: true });
    });
    return true;
  }
  if (message?.type === "ping-native-host") {
    pingNativeHost().then(sendResponse);
    return true;
  }
  if (message?.type === "get-status") {
    chrome.storage.local.get(["companionPing", ...Object.keys(DEFAULT_SETTINGS)]).then((data) => {
      sendResponse({
        installed: true,
        version: data.version ?? DEFAULT_SETTINGS.version,
        settings: {
          blockTrackers: data.blockTrackers !== false,
          cleanLinks: data.cleanLinks !== false,
          fingerprintResistance: Boolean(data.fingerprintResistance),
          pixelHints: data.pixelHints !== false,
        },
        bridge: data.nativeBridge?.connected
          ? "native-messaging"
          : "native-messaging-unavailable",
        ping: data.companionPing ?? null,
        nativeBridge: data.nativeBridge ?? null,
      });
    });
    return true;
  }
  return false;
});

async function pingNativeHost() {
  const settings = await chrome.storage.local.get(DEFAULT_SETTINGS);
  const request = {
    type: "ping",
    protocol_version: 1,
    extension_version: chrome.runtime.getManifest().version,
    settings: {
      blockTrackers: settings.blockTrackers !== false,
      cleanLinks: settings.cleanLinks !== false,
      fingerprintResistance: Boolean(settings.fingerprintResistance),
      pixelHints: settings.pixelHints !== false,
    },
  };

  return new Promise((resolve) => {
    let settled = false;
    const finish = async (result) => {
      if (settled) return;
      settled = true;
      await chrome.storage.local.set({
        nativeBridge: {
          ...result,
          updatedAt: Date.now(),
        },
      });
      resolve(result);
    };

    try {
      const port = chrome.runtime.connectNative(
        "privacy.metadatamask.companion",
      );
      port.onMessage.addListener((response) => {
        void finish({
          connected: response?.type === "pong" && response?.accepted === true,
          detail:
            response?.type === "pong"
              ? "Native host acknowledged companion status."
              : response?.message ?? "Native host returned an unexpected response.",
        });
        port.disconnect();
      });
      port.onDisconnect.addListener(() => {
        const detail =
          chrome.runtime.lastError?.message ??
          "Native host disconnected before acknowledging status.";
        void finish({ connected: false, detail });
      });
      port.postMessage(request);
    } catch (error) {
      void finish({
        connected: false,
        detail:
          error instanceof Error ? error.message : "Native host unavailable.",
      });
    }
  });
}
