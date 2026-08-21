# Tracker DNS

Meta Data Mask blocks tracker / analytics / telemetry domains with a **local
DNS filter** and optional guided system-wide steps. There is no account and no
license gate.

## Modes (honest)

| Mode | Meaning |
| --- | --- |
| `stub` | Blocklist loaded for in-app lookups only |
| `local_proxy` | UDP DNS filter listening (default `127.0.0.1:5353`) |
| `guided` | User must change OS DNS / hosts; Mask has not mutated the system |
| `system_pending` | Elevated helper hosts/resolver apply planned (consented) |

Unknown or guided states are **never** scored as fully protected for
system-wide coverage. A running local proxy can score as protected for
*local filter* coverage while still marking system DNS as pending.

## Local filter behavior

- Crate: `crates/dns-filter`
- Blocked names receive **NXDOMAIN** and are **never forwarded** upstream
- Allowed queries forward to a configurable upstream (default Quad9 `9.9.9.9:53`)
- Prefer non-privileged bind (`5353`). Port `53` is only attempted when
  `prefer_system_port` is set and elevation allows it

Browsers with their own DoH/DoT can bypass any local DNS filter. Disable
browser “secure DNS” or use the browser companion for tracker blocking at the
HTTP layer.

## System resolver → local filter (reversible)

OS DNS APIs (`networksetup` / `nmcli` / `Set-DnsClientServerAddress`) configure
**IP addresses on port 53**. A filter on `127.0.0.1:5353` is **local_proxy only**
and is never claimed as system-wide ownership.

Live apply points the primary interface at `127.0.0.1` and requires:

1. Explicit UI consent
2. Local filter already bound to `127.0.0.1:53` (Start on :53 / elevated)
3. Helper elevation
4. `MDM_HELPER_ALLOW_LIVE_RESOLVER=1`

After apply, Mask **re-reads** OS DNS and only sets `system_resolver_owned` when
loopback is verified. Failed verify triggers best-effort restore. Rollback uses a
Mask state file of the previous servers (or DHCP reset).

## Hosts sinkhole (reversible)

The blocklist engine can render a hosts-file block marked with:

```text
# BEGIN Meta Data Mask Tracker DNS
...
# END Meta Data Mask Tracker DNS
```

The desktop app can **plan**, **apply**, and **rollback** this block through the
system helper. Live writes require:

1. Explicit UI consent
2. Helper elevation (root / admin / `MDM_HELPER_ELEVATED=1` for lab)
3. `MDM_HELPER_ALLOW_LIVE_HOSTS=1`

Without those gates, Mask returns an honest non-applied response and never
silently edits `/etc/hosts` (or the Windows hosts path). Apply creates a
timestamped backup beside the hosts file before replace, then attempts a DNS
cache flush.

## Trust notes

- Upstream choice moves trust for *allowed* queries; blocked names stay local
- Lab blocklists may ship unsigned (`signature_verified: false`). Signed
  manifests verify Ed25519 offline — see [Blocklist signing](blocklist-signing.md)
- No query logs leave the device; counters stay in-process only
