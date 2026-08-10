/**
 * Honest fingerprint resistance: small, reversible mitigations only.
 * This does not make you anonymous and can break sites. Off by default.
 */
(async function fingerprintToggles() {
  let enabled = false;
  try {
    const settings = await chrome.runtime.sendMessage({ type: "get-settings" });
    enabled = Boolean(settings?.fingerprintResistance);
  } catch {
    enabled = false;
  }
  if (!enabled) {
    return;
  }

  const script = document.createElement("script");
  script.textContent = `(() => {
    try {
      const noise = () => Math.floor(Math.random() * 3) - 1;
      const original = HTMLCanvasElement.prototype.toDataURL;
      HTMLCanvasElement.prototype.toDataURL = function (...args) {
        try {
          const ctx = this.getContext("2d");
          if (ctx && this.width > 0 && this.height > 0) {
            const pixel = ctx.getImageData(0, 0, 1, 1);
            pixel.data[0] = (pixel.data[0] + noise() + 256) % 256;
            ctx.putImageData(pixel, 0, 0);
          }
        } catch (_) {}
        return original.apply(this, args);
      };
      Object.defineProperty(navigator, "hardwareConcurrency", {
        get: () => 4,
      });
      Object.defineProperty(navigator, "deviceMemory", {
        get: () => 4,
      });
      document.documentElement.dataset.mdmFp = "limited";
    } catch (_) {}
  })();`;
  (document.documentElement || document.head || document).appendChild(script);
  script.remove();
})();
