import assert from "node:assert/strict";

const items = [
  "scrub-files",
  "leak-vpn",
  "tracker-dns",
  "companion",
  "sync-folders",
  "filenames",
  "recipient",
];

function overall(states) {
  const actionable = states.filter((state) => state !== "na");
  const ready = actionable.filter((state) => state === "done").length;
  const hasBlocked = actionable.some((state) => state === "blocked");
  const hasTodo = actionable.some((state) => state === "todo");
  if (ready === 0 && hasTodo) return "unknown";
  if (hasBlocked || hasTodo) return "attention";
  if (ready === actionable.length) return "ready";
  return "unknown";
}

assert.equal(items.length, 7);
assert.equal(overall(["todo", "todo", "na"]), "unknown");
assert.equal(overall(["done", "blocked", "na"]), "attention");
assert.equal(overall(["done", "done", "na"]), "ready");
console.log("shareCheck self-test passed");
