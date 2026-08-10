#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const companionRoot = join(root, "..");
const manifest = JSON.parse(
  readFileSync(join(companionRoot, "shared/blocklist.v1.json"), "utf8"),
);

const rules = [];
let id = 1;
for (const entry of manifest.entries) {
  const domain = String(entry.domain).toLowerCase().replace(/\.$/, "");
  rules.push({
    id: id++,
    priority: 1,
    action: { type: "block" },
    condition: {
      requestDomains: [domain],
      resourceTypes: [
        "script",
        "xmlhttprequest",
        "image",
        "sub_frame",
        "ping",
        "media",
        "font",
        "websocket",
        "other",
      ],
    },
  });
}

mkdirSync(join(companionRoot, "rules"), { recursive: true });
writeFileSync(
  join(companionRoot, "rules/lab-blocklist.json"),
  `${JSON.stringify(rules, null, 2)}\n`,
);
console.log(`built ${rules.length} DNR rules`);
