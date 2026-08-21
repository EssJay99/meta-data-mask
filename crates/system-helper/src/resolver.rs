//! Consented system-resolver → Mask local DNS filter.
//!
//! OS DNS APIs (networksetup / nmcli / netsh) configure **IP addresses on port 53**.
//! A filter on `127.0.0.1:5353` alone is **not** system-wide; live apply requires the
//! filter on `127.0.0.1:53` (or an honest guided note). Live mutation needs elevation
//! and `MDM_HELPER_ALLOW_LIVE_RESOLVER=1`. Tests use in-memory backends only.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::protocol::{HelperError, ResolverPayload};

/// Env gate for live OS resolver mutation (never enabled in CI by default).
pub const LIVE_RESOLVER_ENV: &str = "MDM_HELPER_ALLOW_LIVE_RESOLVER";
/// Override path for Mask resolver rollback state (tests / lab).
pub const RESOLVER_STATE_ENV: &str = "MDM_HELPER_RESOLVER_STATE_PATH";

const LOOPBACK_DNS: &str = "127.0.0.1";
const SYSTEM_FILTER_PORT: u16 = 53;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverPlan {
    pub platform: String,
    pub service_or_iface: String,
    pub current_servers: Vec<String>,
    pub target_server: String,
    pub filter_bind_addr: String,
    pub filter_ready_for_system: bool,
    pub already_pointed: bool,
    pub guided_steps: Vec<String>,
    pub detail: String,
    pub requires_elevation: bool,
    pub live_gate_enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverApplyOutcome {
    pub applied: bool,
    /// True only after re-read verifies loopback is configured.
    pub system_resolver_owned: bool,
    pub service_or_iface: String,
    pub current_servers: Vec<String>,
    pub state_path: Option<String>,
    pub detail: String,
    pub requires_elevation: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolverStateFile {
    marker: String,
    platform: String,
    service_or_iface: String,
    previous_servers: Vec<String>,
    applied_server: String,
    /// When true, previous was DHCP/"Empty" and rollback clears static DNS.
    previous_was_dhcp: bool,
}

const STATE_MARKER: &str = "Meta Data Mask Tracker DNS resolver";

#[must_use]
pub fn live_resolver_allowed() -> bool {
    env::var_os(LIVE_RESOLVER_ENV).is_some_and(|value| value == "1")
}

#[must_use]
pub fn default_resolver_state_path() -> PathBuf {
    if let Ok(path) = env::var(RESOLVER_STATE_ENV) {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "windows")]
    {
        env::temp_dir().join("mdm-resolver-state.json")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/run/metadata-mask-resolver-state.json")
    }
}

pub fn validate_resolver_payload(payload: &ResolverPayload) -> Result<(), HelperError> {
    let server = payload.dns_server.trim();
    if server != LOOPBACK_DNS {
        return Err(HelperError::InvalidResolverPayload(
            "dns_server must be 127.0.0.1 (OS DNS APIs use port 53)",
        ));
    }
    let bind = payload.filter_bind_addr.trim();
    if bind.is_empty() {
        return Err(HelperError::InvalidResolverPayload(
            "filter_bind_addr is required",
        ));
    }
    Ok(())
}

#[must_use]
pub fn filter_ready_for_system_dns(filter_bind_addr: &str) -> bool {
    let Ok(addr) = filter_bind_addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    addr.ip().is_loopback() && addr.port() == SYSTEM_FILTER_PORT
}

pub trait ResolverBackend {
    fn platform_name(&self) -> &'static str;
    fn inspect(&self) -> Result<ResolverInspect, HelperError>;
    fn apply_loopback(&self, service_or_iface: &str) -> Result<(), HelperError>;
    fn restore(
        &self,
        service_or_iface: &str,
        previous_servers: &[String],
        previous_was_dhcp: bool,
    ) -> Result<(), HelperError>;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolverInspect {
    pub service_or_iface: String,
    pub servers: Vec<String>,
    pub dhcp_or_empty: bool,
}

pub fn plan_system_resolver(
    payload: &ResolverPayload,
    elevation_available: bool,
    backend: &dyn ResolverBackend,
) -> Result<ResolverPlan, HelperError> {
    validate_resolver_payload(payload)?;
    let inspect = backend.inspect()?;
    let filter_ready = filter_ready_for_system_dns(&payload.filter_bind_addr);
    let already = inspect
        .servers
        .iter()
        .any(|s| s.trim() == LOOPBACK_DNS || s.trim() == "127.0.0.1:53");
    let live = live_resolver_allowed();
    let mut guided = vec![
        format!(
            "OS DNS configuration uses port 53. Target server will be {LOOPBACK_DNS} on service/iface '{}'.",
            inspect.service_or_iface
        ),
        format!(
            "Local filter bind is {}. System-wide apply requires the filter on 127.0.0.1:53 (Start filter with prefer_system_port / elevation).",
            payload.filter_bind_addr
        ),
        format!(
            "Live apply needs elevation + {LIVE_RESOLVER_ENV}=1. Rollback restores the previous servers (or DHCP)."
        ),
        "Browsers with DoH can bypass OS DNS — disable secure DNS or use the companion.".to_owned(),
    ];
    if !filter_ready {
        guided.insert(
            1,
            "Honesty: filter is not on :53 — plan/apply will refuse to claim system DNS ownership until the filter listens on 127.0.0.1:53."
                .to_owned(),
        );
    }
    Ok(ResolverPlan {
        platform: backend.platform_name().to_owned(),
        service_or_iface: inspect.service_or_iface,
        current_servers: inspect.servers,
        target_server: LOOPBACK_DNS.to_owned(),
        filter_bind_addr: payload.filter_bind_addr.clone(),
        filter_ready_for_system: filter_ready,
        already_pointed: already,
        guided_steps: guided,
        detail: format!(
            "Plan points system resolver at {LOOPBACK_DNS} (port 53). filter_ready={filter_ready} already={already} elevated={elevation_available} live_gate={live}."
        ),
        requires_elevation: true,
        live_gate_enabled: live,
    })
}

pub fn apply_system_resolver(
    payload: &ResolverPayload,
    elevation_available: bool,
    backend: &dyn ResolverBackend,
    state_path: Option<&Path>,
) -> Result<ResolverApplyOutcome, HelperError> {
    validate_resolver_payload(payload)?;
    let path = state_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_resolver_state_path);
    let inspect = backend.inspect()?;

    if state_path.is_none() {
        if !elevation_available {
            return Ok(ResolverApplyOutcome {
                applied: false,
                system_resolver_owned: false,
                service_or_iface: inspect.service_or_iface,
                current_servers: inspect.servers,
                state_path: None,
                detail: "System resolver apply unavailable without elevation. Local filter on 5353 still works for apps that target it.".to_owned(),
                requires_elevation: true,
            });
        }
        if !live_resolver_allowed() {
            return Ok(ResolverApplyOutcome {
                applied: false,
                system_resolver_owned: false,
                service_or_iface: inspect.service_or_iface,
                current_servers: inspect.servers,
                state_path: None,
                detail: format!(
                    "Elevation present but live resolver apply gated. Set {LIVE_RESOLVER_ENV}=1 after explicit consent. Wrote no OS DNS changes."
                ),
                requires_elevation: false,
            });
        }
    }

    if !filter_ready_for_system_dns(&payload.filter_bind_addr) {
        return Ok(ResolverApplyOutcome {
            applied: false,
            system_resolver_owned: false,
            service_or_iface: inspect.service_or_iface,
            current_servers: inspect.servers,
            state_path: None,
            detail: format!(
                "Refusing system resolver apply: filter bind {} is not 127.0.0.1:53. Start the local filter on port 53 first (elevated prefer_system_port).",
                payload.filter_bind_addr
            ),
            requires_elevation: false,
        });
    }

    let state = ResolverStateFile {
        marker: STATE_MARKER.to_owned(),
        platform: backend.platform_name().to_owned(),
        service_or_iface: inspect.service_or_iface.clone(),
        previous_servers: inspect.servers.clone(),
        applied_server: LOOPBACK_DNS.to_owned(),
        previous_was_dhcp: inspect.dhcp_or_empty,
    };
    write_state(&path, &state)?;
    backend.apply_loopback(&inspect.service_or_iface)?;
    let after = backend.inspect()?;
    let owned = after.servers.iter().any(|s| s.trim() == LOOPBACK_DNS);
    if !owned {
        // Best-effort restore if verify fails.
        let _ = backend.restore(
            &state.service_or_iface,
            &state.previous_servers,
            state.previous_was_dhcp,
        );
        let _ = fs::remove_file(&path);
        return Ok(ResolverApplyOutcome {
            applied: false,
            system_resolver_owned: false,
            service_or_iface: after.service_or_iface,
            current_servers: after.servers,
            state_path: None,
            detail: "Applied DNS change but verification failed — restored previous settings and will not claim system DNS ownership.".to_owned(),
            requires_elevation: false,
        });
    }

    Ok(ResolverApplyOutcome {
        applied: true,
        system_resolver_owned: true,
        service_or_iface: after.service_or_iface,
        current_servers: after.servers,
        state_path: Some(path.display().to_string()),
        detail: format!(
            "System resolver verified pointing at {LOOPBACK_DNS} on {}. Rollback state at {}.",
            state.service_or_iface,
            path.display()
        ),
        requires_elevation: false,
    })
}

pub fn rollback_system_resolver(
    elevation_available: bool,
    backend: &dyn ResolverBackend,
    state_path: Option<&Path>,
) -> Result<ResolverApplyOutcome, HelperError> {
    let path = state_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_resolver_state_path);

    if state_path.is_none() {
        if !elevation_available {
            return Ok(ResolverApplyOutcome {
                applied: false,
                system_resolver_owned: false,
                service_or_iface: String::new(),
                current_servers: Vec::new(),
                state_path: None,
                detail: "System resolver rollback unavailable without elevation.".to_owned(),
                requires_elevation: true,
            });
        }
        if !live_resolver_allowed() {
            return Ok(ResolverApplyOutcome {
                applied: false,
                system_resolver_owned: false,
                service_or_iface: String::new(),
                current_servers: Vec::new(),
                state_path: None,
                detail: format!(
                    "Elevation present but live resolver rollback gated. Set {LIVE_RESOLVER_ENV}=1."
                ),
                requires_elevation: false,
            });
        }
    }

    let Some(state) = read_state(&path)? else {
        let inspect = backend.inspect().unwrap_or(ResolverInspect {
            service_or_iface: String::new(),
            servers: Vec::new(),
            dhcp_or_empty: true,
        });
        return Ok(ResolverApplyOutcome {
            applied: false,
            system_resolver_owned: inspect.servers.iter().any(|s| s.trim() == LOOPBACK_DNS),
            service_or_iface: inspect.service_or_iface,
            current_servers: inspect.servers,
            state_path: None,
            detail: "No Mask resolver state file present; nothing to roll back.".to_owned(),
            requires_elevation: false,
        });
    };

    backend.restore(
        &state.service_or_iface,
        &state.previous_servers,
        state.previous_was_dhcp,
    )?;
    let _ = fs::remove_file(&path);
    let after = backend.inspect()?;
    let still_loopback = after.servers.iter().any(|s| s.trim() == LOOPBACK_DNS);
    Ok(ResolverApplyOutcome {
        applied: true,
        system_resolver_owned: still_loopback,
        service_or_iface: after.service_or_iface,
        current_servers: after.servers,
        state_path: None,
        detail: if still_loopback {
            "Rollback ran but loopback DNS is still present — not claiming clean restore."
                .to_owned()
        } else {
            format!(
                "Restored previous DNS on {} and removed Mask resolver state.",
                state.service_or_iface
            )
        },
        requires_elevation: false,
    })
}

fn write_state(path: &Path, state: &ResolverStateFile) -> Result<(), HelperError> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|_| HelperError::Backend("failed to serialize resolver state"))?;
    fs::write(path, json).map_err(|_| HelperError::Backend("failed to write resolver state"))?;
    Ok(())
}

fn read_state(path: &Path) -> Result<Option<ResolverStateFile>, HelperError> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)
        .map_err(|_| HelperError::Backend("failed to read resolver state"))?;
    let state: ResolverStateFile = serde_json::from_str(&text)
        .map_err(|_| HelperError::Backend("invalid resolver state file"))?;
    if state.marker != STATE_MARKER {
        return Err(HelperError::Backend("resolver state marker mismatch"));
    }
    Ok(Some(state))
}

/// In-memory backend for unit tests — never touches OS DNS.
#[derive(Default)]
pub struct MemoryResolverBackend {
    inner: Mutex<ResolverInspect>,
}

impl MemoryResolverBackend {
    #[must_use]
    pub fn new(service: &str, servers: Vec<String>, dhcp_or_empty: bool) -> Self {
        Self {
            inner: Mutex::new(ResolverInspect {
                service_or_iface: service.to_owned(),
                servers,
                dhcp_or_empty,
            }),
        }
    }
}

impl ResolverBackend for MemoryResolverBackend {
    fn platform_name(&self) -> &'static str {
        "memory"
    }

    fn inspect(&self) -> Result<ResolverInspect, HelperError> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| HelperError::Backend("resolver lock poisoned"))?
            .clone())
    }

    fn apply_loopback(&self, service_or_iface: &str) -> Result<(), HelperError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| HelperError::Backend("resolver lock poisoned"))?;
        guard.service_or_iface = service_or_iface.to_owned();
        guard.servers = vec![LOOPBACK_DNS.to_owned()];
        guard.dhcp_or_empty = false;
        Ok(())
    }

    fn restore(
        &self,
        service_or_iface: &str,
        previous_servers: &[String],
        previous_was_dhcp: bool,
    ) -> Result<(), HelperError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| HelperError::Backend("resolver lock poisoned"))?;
        guard.service_or_iface = service_or_iface.to_owned();
        guard.servers = previous_servers.to_vec();
        guard.dhcp_or_empty = previous_was_dhcp;
        Ok(())
    }
}

/// Platform backend that shells out only when live apply is invoked.
pub struct PlatformResolverBackend;

impl Default for PlatformResolverBackend {
    fn default() -> Self {
        Self
    }
}

impl ResolverBackend for PlatformResolverBackend {
    fn platform_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos"
        }
        #[cfg(target_os = "linux")]
        {
            "linux"
        }
        #[cfg(target_os = "windows")]
        {
            "windows"
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            "unsupported"
        }
    }

    fn inspect(&self) -> Result<ResolverInspect, HelperError> {
        platform_inspect()
    }

    fn apply_loopback(&self, service_or_iface: &str) -> Result<(), HelperError> {
        platform_apply_loopback(service_or_iface)
    }

    fn restore(
        &self,
        service_or_iface: &str,
        previous_servers: &[String],
        previous_was_dhcp: bool,
    ) -> Result<(), HelperError> {
        platform_restore(service_or_iface, previous_servers, previous_was_dhcp)
    }
}

#[cfg(target_os = "macos")]
fn platform_inspect() -> Result<ResolverInspect, HelperError> {
    let service = macos_primary_service().ok_or(HelperError::Backend(
        "could not detect primary networksetup service",
    ))?;
    let output = Command::new("networksetup")
        .args(["-getdnsservers", &service])
        .output()
        .map_err(|_| HelperError::Backend("failed to run networksetup -getdnsservers"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let lower = text.to_ascii_lowercase();
    let dhcp_or_empty = lower.contains("aren't any") || lower.contains("there aren't any");
    let servers: Vec<String> = if dhcp_or_empty {
        Vec::new()
    } else {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    Ok(ResolverInspect {
        service_or_iface: service,
        servers,
        dhcp_or_empty,
    })
}

#[cfg(target_os = "macos")]
fn platform_apply_loopback(service: &str) -> Result<(), HelperError> {
    let status = Command::new("networksetup")
        .args(["-setdnsservers", service, LOOPBACK_DNS])
        .status()
        .map_err(|_| HelperError::Backend("failed to run networksetup -setdnsservers"))?;
    if !status.success() {
        return Err(HelperError::Backend("networksetup -setdnsservers failed"));
    }
    let _ = Command::new("dscacheutil").args(["-flushcache"]).status();
    let _ = Command::new("killall")
        .args(["-HUP", "mDNSResponder"])
        .status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn platform_restore(
    service: &str,
    previous_servers: &[String],
    previous_was_dhcp: bool,
) -> Result<(), HelperError> {
    let status = if previous_was_dhcp || previous_servers.is_empty() {
        Command::new("networksetup")
            .args(["-setdnsservers", service, "Empty"])
            .status()
            .map_err(|_| HelperError::Backend("failed to clear DNS via networksetup"))?
    } else {
        let mut args = vec!["-setdnsservers".to_owned(), service.to_owned()];
        args.extend(previous_servers.iter().cloned());
        Command::new("networksetup")
            .args(&args)
            .status()
            .map_err(|_| HelperError::Backend("failed to restore DNS via networksetup"))?
    };
    if !status.success() {
        return Err(HelperError::Backend("networksetup restore failed"));
    }
    let _ = Command::new("dscacheutil").args(["-flushcache"]).status();
    let _ = Command::new("killall")
        .args(["-HUP", "mDNSResponder"])
        .status();
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_primary_service() -> Option<String> {
    let route = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let route_text = String::from_utf8_lossy(&route.stdout);
    let iface = route_text.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("interface:")
            .map(|value| value.trim().to_owned())
    })?;
    let ports = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()?;
    let ports_text = String::from_utf8_lossy(&ports.stdout);
    let mut current_port = None;
    for line in ports_text.lines() {
        if let Some(rest) = line.strip_prefix("Hardware Port: ") {
            current_port = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("Device: ") {
            if rest.trim() == iface {
                return current_port;
            }
        }
    }
    // Fallback common name.
    Some("Wi-Fi".to_owned())
}

#[cfg(target_os = "linux")]
fn platform_inspect() -> Result<ResolverInspect, HelperError> {
    // Prefer NetworkManager active connection; fall back to resolv.conf nameservers.
    if let Ok(output) = Command::new("nmcli")
        .args([
            "-t",
            "-f",
            "NAME,DEVICE,TYPE",
            "connection",
            "show",
            "--active",
        ])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(line) = text.lines().find(|line| {
                let lower = line.to_ascii_lowercase();
                !lower.contains("loopback") && !lower.contains(":bridge")
            }) {
                let name = line.split(':').next().unwrap_or("").trim();
                if !name.is_empty() {
                    let dns = Command::new("nmcli")
                        .args(["-g", "ipv4.dns", "connection", "show", name])
                        .output()
                        .ok();
                    let servers = dns
                        .map(|out| {
                            String::from_utf8_lossy(&out.stdout)
                                .split(|ch: char| ch == ',' || ch.is_whitespace())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    return Ok(ResolverInspect {
                        service_or_iface: name.to_owned(),
                        dhcp_or_empty: servers.is_empty(),
                        servers,
                    });
                }
            }
        }
    }
    let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let servers: Vec<String> = resolv
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(ResolverInspect {
        service_or_iface: "resolv.conf".to_owned(),
        dhcp_or_empty: servers.is_empty(),
        servers,
    })
}

#[cfg(target_os = "linux")]
fn platform_apply_loopback(service_or_iface: &str) -> Result<(), HelperError> {
    if service_or_iface == "resolv.conf" {
        return Err(HelperError::PlatformUnavailable(
            "Linux live resolver apply needs NetworkManager (nmcli); raw resolv.conf edits are not auto-applied",
        ));
    }
    let status = Command::new("nmcli")
        .args([
            "connection",
            "modify",
            service_or_iface,
            "ipv4.ignore-auto-dns",
            "yes",
            "ipv4.dns",
            LOOPBACK_DNS,
        ])
        .status()
        .map_err(|_| HelperError::Backend("failed to run nmcli connection modify"))?;
    if !status.success() {
        return Err(HelperError::Backend("nmcli connection modify failed"));
    }
    let _ = Command::new("nmcli")
        .args(["connection", "up", service_or_iface])
        .status();
    let _ = Command::new("resolvectl").args(["flush-caches"]).status();
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_restore(
    service_or_iface: &str,
    previous_servers: &[String],
    previous_was_dhcp: bool,
) -> Result<(), HelperError> {
    if service_or_iface == "resolv.conf" {
        return Err(HelperError::PlatformUnavailable(
            "Linux resolver rollback needs NetworkManager connection name",
        ));
    }
    restore_linux_nmcli(service_or_iface, previous_servers, previous_was_dhcp)
}

#[cfg(target_os = "linux")]
fn restore_linux_nmcli(
    service_or_iface: &str,
    previous_servers: &[String],
    previous_was_dhcp: bool,
) -> Result<(), HelperError> {
    let dns_owned = if previous_was_dhcp || previous_servers.is_empty() {
        String::new()
    } else {
        previous_servers.join(",")
    };
    let ignore = if previous_was_dhcp || previous_servers.is_empty() {
        "no"
    } else {
        "yes"
    };
    let status = Command::new("nmcli")
        .args([
            "connection",
            "modify",
            service_or_iface,
            "ipv4.ignore-auto-dns",
            ignore,
            "ipv4.dns",
            dns_owned.as_str(),
        ])
        .status()
        .map_err(|_| HelperError::Backend("failed to run nmcli restore"))?;
    if !status.success() {
        return Err(HelperError::Backend("nmcli restore failed"));
    }
    let _ = Command::new("nmcli")
        .args(["connection", "up", service_or_iface])
        .status();
    Ok(())
}

#[cfg(target_os = "windows")]
fn platform_inspect() -> Result<ResolverInspect, HelperError> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.HardwareInterface} | Select-Object -First 1).Name",
        ])
        .output()
        .map_err(|_| HelperError::Backend("failed to query NetAdapter"))?;
    let iface = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if iface.is_empty() {
        return Err(HelperError::Backend("no active Windows adapter found"));
    }
    let dns = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "(Get-DnsClientServerAddress -InterfaceAlias '{}' -AddressFamily IPv4).ServerAddresses -join ','",
                iface.replace('\'', "''")
            ),
        ])
        .output()
        .map_err(|_| HelperError::Backend("failed to query DnsClientServerAddress"))?;
    let text = String::from_utf8_lossy(&dns.stdout);
    let servers: Vec<String> = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(ResolverInspect {
        service_or_iface: iface,
        dhcp_or_empty: servers.is_empty(),
        servers,
    })
}

#[cfg(target_os = "windows")]
fn platform_apply_loopback(service_or_iface: &str) -> Result<(), HelperError> {
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses ('{}')",
                service_or_iface.replace('\'', "''"),
                LOOPBACK_DNS
            ),
        ])
        .status()
        .map_err(|_| HelperError::Backend("failed to run Set-DnsClientServerAddress"))?;
    if !status.success() {
        return Err(HelperError::Backend("Set-DnsClientServerAddress failed"));
    }
    let _ = Command::new("ipconfig").arg("/flushdns").status();
    Ok(())
}

#[cfg(target_os = "windows")]
fn platform_restore(
    service_or_iface: &str,
    previous_servers: &[String],
    previous_was_dhcp: bool,
) -> Result<(), HelperError> {
    let command = if previous_was_dhcp || previous_servers.is_empty() {
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses",
            service_or_iface.replace('\'', "''")
        )
    } else {
        let joined = previous_servers
            .iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses (@({joined}))",
            service_or_iface.replace('\'', "''")
        )
    };
    let status = Command::new("powershell")
        .args(["-NoProfile", "-Command", &command])
        .status()
        .map_err(|_| HelperError::Backend("failed to restore DnsClientServerAddress"))?;
    if !status.success() {
        return Err(HelperError::Backend("Windows DNS restore failed"));
    }
    let _ = Command::new("ipconfig").arg("/flushdns").status();
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_inspect() -> Result<ResolverInspect, HelperError> {
    Err(HelperError::PlatformUnavailable(
        "system resolver inspect is not implemented on this OS",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_apply_loopback(_service_or_iface: &str) -> Result<(), HelperError> {
    Err(HelperError::PlatformUnavailable(
        "system resolver apply is not implemented on this OS",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_restore(
    _service_or_iface: &str,
    _previous_servers: &[String],
    _previous_was_dhcp: bool,
) -> Result<(), HelperError> {
    Err(HelperError::PlatformUnavailable(
        "system resolver rollback is not implemented on this OS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_state() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("mdm-resolver-test-{stamp}.json"))
    }

    #[test]
    fn rejects_non_loopback_target() {
        let payload = ResolverPayload {
            dns_server: "8.8.8.8".to_owned(),
            filter_bind_addr: "127.0.0.1:53".to_owned(),
        };
        assert!(validate_resolver_payload(&payload).is_err());
    }

    #[test]
    fn filter_port_honesty() {
        assert!(filter_ready_for_system_dns("127.0.0.1:53"));
        assert!(!filter_ready_for_system_dns("127.0.0.1:5353"));
    }

    #[test]
    fn memory_apply_rollback_round_trip() {
        let path = temp_state();
        let backend = MemoryResolverBackend::new("Wi-Fi", vec!["1.1.1.1".to_owned()], false);
        let payload = ResolverPayload {
            dns_server: LOOPBACK_DNS.to_owned(),
            filter_bind_addr: "127.0.0.1:53".to_owned(),
        };
        let plan = plan_system_resolver(&payload, true, &backend).expect("plan");
        assert!(plan.filter_ready_for_system);
        assert!(!plan.already_pointed);

        let applied = apply_system_resolver(&payload, true, &backend, Some(&path)).expect("apply");
        assert!(applied.applied);
        assert!(applied.system_resolver_owned);
        assert!(path.exists());

        let rolled = rollback_system_resolver(true, &backend, Some(&path)).expect("rollback");
        assert!(rolled.applied);
        assert!(!rolled.system_resolver_owned);
        assert!(!path.exists());
        let inspect = backend.inspect().expect("inspect");
        assert_eq!(inspect.servers, vec!["1.1.1.1".to_owned()]);
    }

    #[test]
    fn refuses_system_claim_when_filter_on_5353() {
        let path = temp_state();
        let backend = MemoryResolverBackend::new("Wi-Fi", vec!["9.9.9.9".to_owned()], false);
        let payload = ResolverPayload {
            dns_server: LOOPBACK_DNS.to_owned(),
            filter_bind_addr: "127.0.0.1:5353".to_owned(),
        };
        let outcome = apply_system_resolver(&payload, true, &backend, Some(&path)).expect("gated");
        assert!(!outcome.applied);
        assert!(!outcome.system_resolver_owned);
        assert!(outcome.detail.contains("127.0.0.1:53"));
        assert!(!path.exists());
    }

    #[test]
    fn live_gate_blocks_without_env() {
        let _lock = crate::test_env::ENV_LOCK.lock().expect("env lock");
        env::remove_var(LIVE_RESOLVER_ENV);
        let backend = MemoryResolverBackend::new("Wi-Fi", vec!["9.9.9.9".to_owned()], false);
        let payload = ResolverPayload {
            dns_server: LOOPBACK_DNS.to_owned(),
            filter_bind_addr: "127.0.0.1:53".to_owned(),
        };
        let outcome = apply_system_resolver(&payload, true, &backend, None).expect("gated");
        assert!(!outcome.applied);
        assert!(outcome.detail.contains(LIVE_RESOLVER_ENV));
    }
}
