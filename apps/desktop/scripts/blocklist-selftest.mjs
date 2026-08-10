import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(
  readFileSync(join(root, "../src/data/blocklist.v1.json"), "utf8"),
);

assert.equal(manifest.version, 1);
assert.ok(Array.isArray(manifest.entries));
assert.ok(manifest.entries.length >= 10);

const domains = new Set(
  manifest.entries.map((entry) => entry.domain.toLowerCase()),
);
assert.ok(domains.has("google-analytics.com"));

function isBlocked(host) {
  let current = host.trim().replace(/\.$/, "").toLowerCase();
  for (;;) {
    if (domains.has(current)) return true;
    const dot = current.indexOf(".");
    if (dot < 0) return false;
    const rest = current.slice(dot + 1);
    if (!rest.includes(".")) return false;
    current = rest;
  }
}

assert.equal(isBlocked("www.google-analytics.com"), true);
assert.equal(isBlocked("example.com"), false);
console.log("blocklist self-test passed");
