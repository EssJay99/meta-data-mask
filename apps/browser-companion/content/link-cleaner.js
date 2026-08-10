const TRACKING_PARAMS = new Set([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "gclid",
  "gbraid",
  "wbraid",
  "fbclid",
  "mc_eid",
  "mc_cid",
  "igshid",
  "si",
  "yclid",
  "msclkid",
  "_hsenc",
  "_hsmi",
  "vero_id",
  "ref_src",
  "ref_url",
]);

function cleanUrl(raw) {
  try {
    const url = new URL(raw, location.href);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    let changed = false;
    for (const key of [...url.searchParams.keys()]) {
      const lower = key.toLowerCase();
      if (
        TRACKING_PARAMS.has(lower) ||
        lower.startsWith("utm_") ||
        lower.endsWith("_clid")
      ) {
        url.searchParams.delete(key);
        changed = true;
      }
    }
    return changed ? url : null;
  } catch {
    return null;
  }
}

async function enabled() {
  try {
    const settings = await chrome.runtime.sendMessage({ type: "get-settings" });
    return settings?.cleanLinks !== false;
  } catch {
    return true;
  }
}

function scrubDocumentLinks() {
  for (const anchor of document.querySelectorAll("a[href]")) {
    const cleaned = cleanUrl(anchor.href);
    if (cleaned) {
      anchor.href = cleaned.toString();
    }
  }
}

enabled().then((on) => {
  if (!on) {
    return;
  }
  scrubDocumentLinks();
  const observer = new MutationObserver(() => scrubDocumentLinks());
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
  });
});
