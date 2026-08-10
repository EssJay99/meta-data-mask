#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

assert.equal(manifest.manifest_version, 3);
assert.ok(manifest.permissions.includes("storage"));
assert.ok(manifest.permissions.includes("declarativeNetRequest"));
assert.ok(manifest.permissions.includes("nativeMessaging"));
assert.ok(!manifest.permissions.includes("webRequest"));
assert.ok(!manifest.permissions.includes("tabs"));
assert.ok(manifest.content_security_policy?.extension_pages.includes("script-src 'self'"));
assert.ok(existsSync(join(root, "rules/lab-blocklist.json")));
assert.ok(existsSync(join(root, "background/service-worker.js")));
assert.ok(existsSync(join(root, "popup/popup.html")));
assert.ok(existsSync(join(root, "native-host/install-host.mjs")));

const rules = JSON.parse(readFileSync(join(root, "rules/lab-blocklist.json"), "utf8"));
assert.ok(Array.isArray(rules) && rules.length > 0);
assert.equal(rules[0].action.type, "block");

console.log("browser companion validate passed");
