import assert from "node:assert/strict";

const platforms = ["macos", "windows", "linux", "unknown"];

function stepsFor(platform) {
  if (platform === "macos") return ["firewall", "airdrop", "sharing", "bonjour"];
  if (platform === "windows") return ["discovery", "llmnr", "netbios", "wsd"];
  if (platform === "linux") return ["avahi", "resolved", "firewall"];
  return ["discovery", "shares"];
}

function summarize(states) {
  if (states.every((state) => state === "todo")) return "unknown";
  if (states.every((state) => state === "done" || state === "skipped")) {
    return "protected";
  }
  return "attention";
}

for (const platform of platforms) {
  const steps = stepsFor(platform);
  assert.ok(steps.length >= 2);
  assert.equal(
    summarize(steps.map(() => "todo")),
    "unknown",
  );
  assert.equal(
    summarize(steps.map(() => "done")),
    "protected",
  );
  assert.equal(summarize(["done", "todo"]), "attention");
}

console.log("lanQuiet self-test passed");
