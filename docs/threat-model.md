# Threat model

Status: draft foundation, 2026-08-07.

## Mission

Meta Data Mask reduces data harvesting that can constrain an individual's
privacy, autonomy, expression, association, movement, or economic freedom.
Individuals have a right to privacy that is routinely ignored by commercial
collectors and by government surveillance systems — including insecure
government networks that have been breached. The product must provide **real**
protection where claimed, never theater, and must accurately distinguish
protection from advice and unavoidable limits.

## Adversaries

1. Advertising and analytics companies correlating activity across contexts.
2. Data brokers combining public, purchased, inferred, and leaked records.
3. Criminals performing phishing, credential theft, stalking, or extortion.
4. Network operators observing destinations, timing, DNS, and location.
5. Platforms collecting telemetry, identifiers, content, and social graphs.
6. Employers, schools, or household administrators on managed devices.
7. Government bulk collectors and targeted investigators.
8. Malicious applications with user-level or elevated local access.
9. People with temporary or permanent physical access to a device.
10. Meta Data Mask itself, if its product design collects unnecessary data.

## Assumptions

- A supported operating system is not already fully compromised.
- The user controls the device; managed devices are detected and treated as
  constrained environments, not targets for bypass.
- Cryptographic primitives and signed release keys remain secure.
- A VPN changes who can observe network metadata; it does not remove it.
- Logging into an identified account reveals identity to that service.

## Coverage labels

- `Product`: directly mitigated by the desktop app or optional VPN.
- `Companion`: mitigated by an official browser helper.
- `Guided`: the app verifies and guides a reversible user/OS setting.
- `Ecosystem`: recommend a specialized, auditable tool instead of duplicating it.
- `Limit`: cannot be safely or honestly solved by this product alone.

No threat may appear as "protected" unless an automated test can verify the
claimed property. Guidance completion is reported separately from protection.

## Threat catalog

| Domain | Threat examples | Coverage |
| --- | --- | --- |
| Network | ISP observation, IP geolocation, DNS, IPv6/WebRTC leaks | Product |
| Traffic classification | DPI, VPN protocol fingerprinting | Product with optional VPN |
| Browser | trackers, pixels, redirect links, fingerprinting, bounce tracking | Companion |
| Files | EXIF/GPS, authors, revisions, paths, thumbnails | Product |
| Sensors | camera, microphone, location, screen capture | Product/Guided |
| Clipboard | background reads and accidental secret disclosure | Product |
| Local network | mDNS, LLMNR, NetBIOS, Wi-Fi/Bluetooth discovery | Product/Guided |
| OS/platform | advertising IDs, diagnostics, voice assistants, cloud sync | Guided/Product |
| Identity | password reuse, aliases, social login, recovery paths | Guided/Ecosystem |
| Communications | contact upload, messenger metadata, email pixels | Companion/Guided/Ecosystem |
| Economic | payment and purchase profiling, loyalty identifiers | Guided/Ecosystem |
| Data brokers | people-search dossiers, inferred relationships | Guided/Ecosystem |
| AI systems | prompt retention, training, local/copilot telemetry | Guided/Product |
| Biometrics | face, voice, typing cadence, behavioral inference | Guided/Limit |
| Mobility | Wi-Fi probes, Bluetooth beacons, vehicle/location history | Guided/Limit |
| Smart devices | IoT telemetry, household graph, voice capture | Guided/Ecosystem |
| Health/reproductive | app telemetry, searches, location and purchase inference | Guided/Ecosystem |
| Children/family | school platforms, parental apps, family graph | Guided/Limit |
| Workplace/school | MDM, DLP, keylogging, invigilation | Guided/Limit |
| Physical access | disk seizure, cold boot, shoulder surfing | Guided/Ecosystem/Limit |
| Malware | infostealers, RATs, malicious extensions | Ecosystem |
| Social engineering | phishing, support scams, consent phishing | Companion/Guided |
| Supply chain | malicious dependencies, update compromise | Product engineering |
| Legal coercion | subpoenas, compelled access, retention laws | Product minimization/Limit |
| Side channels | traffic timing, packet size, global correlation | Product research/Limit |
| Availability | blocking, censorship, account termination | Product/Ecosystem/Limit |

## Additional threats discovered during architecture review

The following frequently missed vectors are included from the beginning:

- Behavioral biometrics: typing cadence, mouse dynamics, and usage schedules.
- Relationship graphs inferred from shared IPs, contacts, co-location, or payments.
- Unique TLS/application fingerprints even when content is encrypted.
- Link decoration (`utm_*`, click IDs) copied between apps.
- Crash reports, logs, core dumps, swap, and temporary-file residue.
- Update checks becoming a new tracking beacon (avoid account/entitlement
  phone-home; keep updates optional and privacy-preserving).
- Accessibility APIs that can expose screen and input content to local apps.
- Browser extension supply-chain compromise and excessive permissions.
- Captive portals and pre-tunnel traffic during startup/reconnect.
- Time-zone, locale, language, font, monitor, GPU, and power-state fingerprints.
- DNS blocking breakage that pressures users to disable all protection.
- Backups retaining data after local deletion.
- Correlation caused by a stable third-party VPN account, payment, peer key, or
  exit pattern (Mask itself does not require such an account).
- Abuse of privacy features by unauthorized users on shared devices.

## Security objectives

1. Local features work offline and send no activity telemetry by default.
2. Core protection requires no accounts, license keys, or entitlement phone-home.
3. Signed manifests contain data only; they can never execute arbitrary code.
4. Each privileged operation is narrow, explicit, reversible, and auditable.
5. A shield failure is visible and never silently reported as protection.
6. The app coexists with third-party VPN and security products.
7. Sensitive diagnostics are redacted before any opt-in report leaves a device.
8. VPN control and data planes do not persist source IP, DNS, or traffic logs.
9. Trust claims are falsifiable (`docs/no-logs.md`, `docs/client-auditability.md`).
10. Mask-managed tunnels may offer an opt-in kill switch; until applied, the UI
    must not claim fail-closed protection.

## Explicit non-goals

- Rootkits, process hiding, antivirus/EDR or MDM bypass.
- Anti-forensics intended to defeat lawful examination.
- Intercepting another user's traffic or credentials.
- Guaranteeing anonymity after endpoint compromise or identified-account login.
- Replacing antivirus, a password manager, encrypted messenger, or Tor.

## Verification policy

Each `Product` claim must eventually have:

- a falsifiable expected outcome;
- supported OS/version boundaries;
- unit and integration coverage;
- a visible degraded/error state;
- a rollback path;
- independent audit evidence before marketing it as hardened.
