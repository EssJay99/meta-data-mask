import assert from "node:assert/strict";

function companionShieldState(state) {
  if (state === "installed") return "protected";
  if (state === "pending_bridge") return "attention";
  return "unknown";
}

assert.equal(companionShieldState("installed"), "protected");
assert.equal(companionShieldState("missing"), "unknown");
assert.equal(companionShieldState("pending_bridge"), "attention");
console.log("companion status self-test passed");
