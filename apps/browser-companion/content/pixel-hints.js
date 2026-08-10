const BEACON_HINTS = [
  "google-analytics.com",
  "googletagmanager.com",
  "facebook.net",
  "pixel.facebook.com",
  "doubleclick.net",
  "scorecardresearch.com",
  "hotjar.com",
  "segment.io",
  "amplitude.com",
  "mixpanel.com",
];

function looksLikePixel(node) {
  if (!(node instanceof HTMLImageElement)) {
    return false;
  }
  const src = node.currentSrc || node.src || node.getAttribute("src") || "";
  if (!src) {
    return false;
  }
  const tiny =
    (Number(node.width) > 0 && Number(node.width) <= 2) ||
    (Number(node.height) > 0 && Number(node.height) <= 2) ||
    (Number(node.naturalWidth) > 0 && Number(node.naturalWidth) <= 2);
  const matched = BEACON_HINTS.some((domain) => src.includes(domain));
  return Boolean(tiny || matched);
}

async function enabled() {
  try {
    const settings = await chrome.runtime.sendMessage({ type: "get-settings" });
    return settings?.pixelHints !== false;
  } catch {
    return true;
  }
}

function annotate(node) {
  if (!looksLikePixel(node) || node.dataset.mdmPixelHint === "1") {
    return;
  }
  node.dataset.mdmPixelHint = "1";
  node.title =
    (node.title ? `${node.title} · ` : "") +
    "Meta Data Mask: possible tracking pixel/beacon";
  node.style.outline = "1px dashed #c47b2c";
}

enabled().then((on) => {
  if (!on) {
    return;
  }
  for (const img of document.querySelectorAll("img")) {
    annotate(img);
  }
  const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node instanceof HTMLImageElement) {
          annotate(node);
        } else if (node.querySelectorAll) {
          for (const img of node.querySelectorAll("img")) {
            annotate(img);
          }
        }
      }
    }
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
});
