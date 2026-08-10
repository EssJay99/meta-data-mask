#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const args = parseArgs(process.argv.slice(2));
const supportedBrowsers = new Set(["chrome", "chromium", "edge", "firefox"]);
if (!supportedBrowsers.has(args.browser)) {
  fail("--browser must be chrome, chromium, edge, or firefox");
}
if (!args.hostPath || !isAbsolute(args.hostPath)) {
  fail("--host-path must be an absolute path to metadata-mask-companion-host");
}
if (args.browser !== "firefox" && !/^[a-p]{32}$/.test(args.extensionId ?? "")) {
  fail("Chromium browsers require --extension-id (32 lowercase a-p characters)");
}

const here = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(here, "../../..");
const templateName =
  args.browser === "firefox" ? "firefox.json.template" : "chromium.json.template";
const templatePath = join(
  repositoryRoot,
  "services/companion-host/manifests",
  templateName,
);
const template = readFileSync(templatePath, "utf8");
const manifest = template
  .replaceAll("__HOST_PATH__", escapeJsonPath(args.hostPath))
  .replaceAll("__EXTENSION_ID__", args.extensionId ?? "");
const destination = manifestDestination(args.browser);

console.log(`Browser: ${args.browser}`);
console.log(`Manifest destination: ${destination}`);
console.log(`Host executable: ${args.hostPath}`);

if (!args.install) {
  console.log("Dry run only. Re-run with --install to write the manifest.");
  if (platform() === "win32") {
    console.log(windowsRegistryCommand(args.browser, destination));
  }
  process.exit(0);
}

mkdirSync(dirname(destination), { recursive: true });
writeFileSync(destination, `${manifest.trim()}\n`, { mode: 0o600 });
console.log("Native-host manifest written.");

if (platform() === "win32") {
  console.log("Windows also requires registry registration. Run in a user shell:");
  console.log(windowsRegistryCommand(args.browser, destination));
}

function parseArgs(values) {
  const parsed = {
    browser: "chrome",
    extensionId: undefined,
    hostPath: undefined,
    install: false,
  };
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value === "--install") parsed.install = true;
    else if (value === "--browser") parsed.browser = values[++index];
    else if (value === "--extension-id") parsed.extensionId = values[++index];
    else if (value === "--host-path") parsed.hostPath = values[++index];
    else fail(`Unknown argument: ${value}`);
  }
  return parsed;
}

function manifestDestination(browser) {
  const name = "privacy.metadatamask.companion.json";
  if (platform() === "darwin") {
    const roots = {
      chrome: "Library/Application Support/Google/Chrome/NativeMessagingHosts",
      chromium: "Library/Application Support/Chromium/NativeMessagingHosts",
      edge: "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
      firefox: "Library/Application Support/Mozilla/NativeMessagingHosts",
    };
    return join(homedir(), roots[browser], name);
  }
  if (platform() === "win32") {
    const local = process.env.LOCALAPPDATA;
    if (!local) fail("LOCALAPPDATA is not set");
    return join(local, "Meta Data Mask", "NativeMessagingHosts", browser, name);
  }
  const config = process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config");
  const roots = {
    chrome: "google-chrome/NativeMessagingHosts",
    chromium: "chromium/NativeMessagingHosts",
    edge: "microsoft-edge/NativeMessagingHosts",
    firefox: "mozilla/native-messaging-hosts",
  };
  return join(config, roots[browser], name);
}

function windowsRegistryCommand(browser, manifestPath) {
  const keys = {
    chrome: "HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts",
    chromium: "HKCU\\Software\\Chromium\\NativeMessagingHosts",
    edge: "HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts",
    firefox: "HKCU\\Software\\Mozilla\\NativeMessagingHosts",
  };
  return `reg add "${keys[browser]}\\privacy.metadatamask.companion" /ve /t REG_SZ /d "${manifestPath}" /f`;
}

function escapeJsonPath(value) {
  return value.replaceAll("\\", "\\\\");
}

function fail(message) {
  console.error(message);
  process.exit(2);
}
