import assert from "node:assert/strict";

const modes = ["product", "companion", "guided", "ecosystem", "limit"];
const steps = 10;

function overall(doneCount, total) {
  if (doneCount === 0) return "unknown";
  if (doneCount === total) return "protected";
  return "attention";
}

assert.equal(modes.length, 5);
assert.equal(overall(0, steps), "unknown");
assert.equal(overall(4, steps), "attention");
assert.equal(overall(steps, steps), "protected");
console.log("identityCoach self-test passed");
