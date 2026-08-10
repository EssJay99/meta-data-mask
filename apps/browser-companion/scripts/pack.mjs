#!/usr/bin/env node
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist/chromium");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

for (const part of [
  "manifest.json",
  "background",
  "content",
  "shared",
  "popup",
  "icons",
  "rules",
  "native-host",
]) {
  cpSync(join(root, part), join(out, part), { recursive: true });
}

console.log(`packed companion to ${out}`);
console.log("Load unpacked in Chromium: chrome://extensions → Developer mode → Load unpacked → dist/chromium");
