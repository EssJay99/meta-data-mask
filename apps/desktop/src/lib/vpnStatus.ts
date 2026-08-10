export type VpnPreferences = {
  entitlement: "not_subscribed" | "active" | "expired" | "unavailable";
  ourConfigPresent: boolean;
};

const STORAGE_KEY = "mdm.vpn.preferences.v1";

const defaults: VpnPreferences = {
  entitlement: "not_subscribed",
  ourConfigPresent: false,
};

export function loadVpnPreferences(): VpnPreferences {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return defaults;
    }
    const parsed = JSON.parse(raw) as Partial<VpnPreferences>;
    return {
      entitlement: normalizeEntitlement(parsed.entitlement),
      ourConfigPresent: Boolean(parsed.ourConfigPresent),
    };
  } catch {
    return defaults;
  }
}

export function saveVpnPreferences(preferences: VpnPreferences): VpnPreferences {
  const next = {
    entitlement: normalizeEntitlement(preferences.entitlement),
    ourConfigPresent: Boolean(preferences.ourConfigPresent),
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  return next;
}

function normalizeEntitlement(
  value: unknown,
): VpnPreferences["entitlement"] {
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
