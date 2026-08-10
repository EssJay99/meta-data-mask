const fields = [
  "blockTrackers",
  "cleanLinks",
  "pixelHints",
  "fingerprintResistance",
];

async function load() {
  const settings = await chrome.runtime.sendMessage({ type: "get-settings" });
  for (const field of fields) {
    const input = document.getElementById(field);
    input.checked = Boolean(settings?.[field]);
    input.addEventListener("change", async () => {
      const next = {};
      for (const key of fields) {
        next[key] = document.getElementById(key).checked;
      }
      await chrome.runtime.sendMessage({ type: "set-settings", settings: next });
      document.getElementById("status").textContent = "Saved locally";
    });
  }
  await chrome.runtime.sendMessage({ type: "ping-native-host" });
  const status = await chrome.runtime.sendMessage({ type: "get-status" });
  document.getElementById("status").textContent =
    `v${status.version} · bridge ${status.bridge}`;
}

load();
