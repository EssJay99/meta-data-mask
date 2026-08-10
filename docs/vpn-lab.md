# VPN lab (Phase 2)

Single-node WireGuard lab for validating operated-VPN packaging. Local Meta
Data Mask shields remain usable with **no VPN**, **any third-party VPN**, or
this lab tunnel.

## What this lab is

- one Ubuntu host as a WireGuard server (`wg0`);
- Unbound bound to the WireGuard address only;
- nftables default-deny forward with explicit allow for established traffic;
- Ansible role under `infra/ansible/roles/wireguard/`.

## What this lab is not

- a production VPN network;
- a silent system DNS override for clients;
- a requirement for File Scrub, Leak Guard, Tracker DNS, or companion features;
- automatic client routing changes (desktop still **plans** only).

## Deploy a lab node

```bash
cp infra/ansible/inventory/lab.example.yml /secure/path/lab.yml
# fill ansible_host, vaulted private key, and one peer public key

ansible-playbook -i /secure/path/lab.yml infra/ansible/site.yml \
  --extra-vars "wireguard_private_key=$(wg genkey)"
```

Generate peer keys on an offline or operator workstation:

```bash
wg genkey | tee client.key | wg pubkey > client.pub
```

Keep `client.key` out of git. Desktop import requires `PrivateKeyRef` (path or
keychain id) and **rejects** inline `PrivateKey =` material.

## Client import + prepare-connect + consented apply (desktop)

1. Open the VPN panel in the desktop app.
2. Choose **Lab** (Mask-managed). Kill switch defaults to **requested** (opt-in).
3. Paste a wg-quick conf that uses `PrivateKeyRef` (see
   `infra/wireguard-examples/lab-client.example.conf`).
4. **Import profile** — validates shape and caches a sanitized profile.
5. **Prepare connect** — returns a non-mutating `ConnectionPlan` plus helper
   platform/elevation status (`applies_changes: false`).
6. Check **I consent…**, then **Apply (consented)**.
   - macOS + elevation + `wg-quick`: attempts live bring-up; optional pf kill switch.
   - Without elevation/tools, or on Windows/Linux stubs: honest unavailable / not connected.
7. Status sets `claimsConnected` only when the helper **and** OS interface checks agree.
8. **Teardown** (with consent) reverses Mask-managed tunnel/kill-switch state.

BYO profiles stay `management: external`. Mask will not claim kill-switch ownership
for third-party VPNs.

## Fail-closed

When a Mask-managed kill switch was applied and the tunnel later drops, the helper
enters `fail_closed`: non-tunnel egress remains blocked until reconnect or consented
disable/teardown. The UI must not report connected/protected in that state.

## Still deferred

- Production code-signed helper bootstrap (plist/binary installers);
- Linux live wg-quick bring-up (nft kill-switch foundations are gated);
- Windows Filtering Platform live filters;
- Continuous background watcher thread (status-refresh watcher is active).
