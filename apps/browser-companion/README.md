# Browser Companion

Local-first MV3 extension for Meta Data Mask.

## Load (Chromium)

```bash
npm run check --workspace @metadata-mask/browser-companion
npm run pack:chromium --workspace @metadata-mask/browser-companion
```

Then Chrome/Edge → `chrome://extensions` → Developer mode → Load unpacked →
`apps/browser-companion/dist/chromium`.

Firefox: same folder usually loads as a temporary add-on (`about:debugging`).

## Capabilities (v0.1)

| Feature | Behavior |
| --- | --- |
| Tracker blocking | `declarativeNetRequest` rules from lab blocklist |
| Link cleaning | Strips `utm_*` / click IDs from in-page links |
| Pixel hints | Outlines likely 1×1 / known beacon images |
| Fingerprint noise | Optional, off by default, limited and may break sites |

## Desktop status bridging

1. **Now:** desktop stores a manual companion status in localStorage
   (`mdm.companion.status.v1`). Share Check can mark the companion item done
   when status is `installed`.
2. **Next:** a native messaging host (`privacy.metadatamask.companion`) will let
   the extension report `get-status` to the Tauri app without reading browsing
   history.
3. **Not done:** automatic detection from the desktop WebView alone (browsers
   isolate extensions from random pages/apps).

No browsing history is collected. Permissions stay minimal (`storage`,
`declarativeNetRequest`). Host access is optional and not required for DNR
rules from the packaged lab list.
