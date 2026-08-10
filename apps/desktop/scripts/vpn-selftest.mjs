import assert from "node:assert/strict";

function normalizeEntitlement(value) {
  if (
    value === "active" ||
    value === "expired" ||
    value === "unavailable" ||
    value === "not_subscribed"
  ) {
    return value;
  }
  return "not_subscribed";
}

function statusFromObservation(byo, ourConfigPresent, entitlement) {
  if (byo) {
    return {
      mode: "bring_your_own",
      tunnelUp: true,
      localShieldsIndependent: true,
      killSwitchEligible: false,
    };
  }
  if (entitlement === "active") {
    return {
      mode: "our_vpn_pending",
      tunnelUp: false,
      localShieldsIndependent: true,
      configPresent: ourConfigPresent,
    };
  }
  return {
    mode: "none",
    tunnelUp: false,
    localShieldsIndependent: true,
  };
}

function managementForSource(source) {
  return source === "bring_your_own" ? "external" : "mask_managed";
}

function killSwitchEligible(management) {
  return management === "mask_managed";
}

/** UI must never treat "unknown / not connected" as protected. */
function vpnTone(mode, tunnelUp) {
  if (mode === "bring_your_own" || (mode === "our_vpn_connected" && tunnelUp)) {
    return "ok";
  }
  if (mode === "our_vpn_pending" || mode === "mask_managed_pending") {
    return "attention";
  }
  return "unknown";
}

assert.equal(normalizeEntitlement("nope"), "not_subscribed");
assert.equal(statusFromObservation(true, false, "not_subscribed").mode, "bring_your_own");
assert.equal(statusFromObservation(true, false, "not_subscribed").tunnelUp, true);
assert.equal(statusFromObservation(false, true, "active").mode, "our_vpn_pending");
assert.equal(statusFromObservation(false, true, "active").tunnelUp, false);
assert.equal(statusFromObservation(false, false, "not_subscribed").mode, "none");
assert.equal(managementForSource("lab"), "mask_managed");
assert.equal(managementForSource("bring_your_own"), "external");
assert.equal(killSwitchEligible("mask_managed"), true);
assert.equal(killSwitchEligible("external"), false);
assert.equal(vpnTone("none", false), "unknown");
assert.equal(vpnTone("our_vpn_pending", false), "attention");
assert.notEqual(vpnTone("none", false), "ok");

function claimsConnected(mode, verifiedInterface, helperClaims) {
  if (mode === "bring_your_own") {
    return verifiedInterface;
  }
  return Boolean(helperClaims && verifiedInterface);
}

assert.equal(claimsConnected("mask_managed_connected", false, true), false);
assert.equal(claimsConnected("mask_managed_connected", true, true), true);
assert.equal(claimsConnected("mask_managed_pending", true, false), false);
console.log("vpnStatus self-test passed");
