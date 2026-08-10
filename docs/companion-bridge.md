# Companion ↔ desktop status bridge

## Goal

Let Meta Data Mask desktop know whether the browser companion is installed and
which shields are enabled — without collecting browsing history.

## Current (v0.1)

| Channel | Behavior |
| --- | --- |
| Native message | Extension pings `privacy.metadatamask.companion` with version and boolean settings only |
| Status file | Host atomically writes a private per-user `companion-status.json` |
| Desktop detect | Tauri reads the status and marks stale pings after seven days |
| Manual fallback | Vite preview / unregistered browsers can still use the local manual mark |
| Share Check | Companion item becomes `done` when status is installed |
| Privacy Score | Companion contributes when state is `protected` or `attention` |
| Extension storage | Companion stores `companionPing` in `chrome.storage.local` only |

Desktop cannot see Chromium extension storage by itself.

## Planned native messaging

The Rust host and manifest installer scaffolding are now present:

- `services/companion-host/`
- `apps/browser-companion/native-host/install-host.mjs`

After compiling `metadata-mask-companion-host`, run the installer in dry-run
mode first:

```bash
node apps/browser-companion/native-host/install-host.mjs \
  --browser chrome \
  --extension-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --host-path /absolute/path/to/metadata-mask-companion-host
```

Add `--install` only after checking the destination. Windows writes the
manifest and prints (but does not execute) the required per-user registry
command. Browser extension IDs must be replaced with the actual published or
unpacked ID.

No URLs, titles, history, or page contents are accepted by the strict protocol
schema. Messages are capped at 64 KiB.

## Explicit non-goals

- Reading history, cookies, or form data
- Remote phone-home of browsing activity
- Forcing `<all_urls>` host permission for basic lab DNR rules
