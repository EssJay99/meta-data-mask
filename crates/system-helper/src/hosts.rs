//! Reversible Mask-managed hosts-file DNS sinkhole.
//!
//! Live writes require elevation and `MDM_HELPER_ALLOW_LIVE_HOSTS=1`.
//! Tests use temporary hosts paths and never touch the real system file.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use metadata_mask_blocklist::{
    hosts_contains_mask_block, merge_hosts_sinkhole, strip_hosts_sinkhole, HOSTS_BEGIN_MARKER,
    HOSTS_END_MARKER,
};
use serde::{Deserialize, Serialize};

use crate::protocol::{HelperError, HostsPayload};

/// Env gate for live hosts mutation (never enabled in CI by default).
pub const LIVE_HOSTS_ENV: &str = "MDM_HELPER_ALLOW_LIVE_HOSTS";
/// Optional override for hosts path (tests / lab).
pub const HOSTS_PATH_ENV: &str = "MDM_HELPER_HOSTS_PATH";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsPlan {
    pub hosts_path: String,
    pub backup_path: String,
    pub already_applied: bool,
    pub domain_lines: u32,
    pub preview: String,
    pub detail: String,
    pub requires_elevation: bool,
    pub live_gate_enabled: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsApplyOutcome {
    pub applied: bool,
    pub hosts_path: String,
    pub backup_path: Option<String>,
    pub system_dns_override: bool,
    pub detail: String,
    pub requires_elevation: bool,
}

#[must_use]
pub fn default_hosts_path() -> PathBuf {
    if let Ok(path) = env::var(HOSTS_PATH_ENV) {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

#[must_use]
pub fn live_hosts_allowed() -> bool {
    env::var_os(LIVE_HOSTS_ENV).is_some_and(|value| value == "1")
}

#[must_use]
pub fn process_looks_elevated() -> bool {
    if env::var_os("MDM_HELPER_ELEVATED").is_some_and(|value| value == "1") {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        libc_geteuid() == 0
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn libc_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid is a pure POSIX query.
    unsafe { geteuid() }
}

pub fn validate_hosts_block(block: &str) -> Result<(), HelperError> {
    if !hosts_contains_mask_block(block) {
        return Err(HelperError::InvalidHostsPayload(
            "block must include Mask BEGIN/END markers",
        ));
    }
    if block.lines().count() > 20_000 {
        return Err(HelperError::InvalidHostsPayload("hosts block is too large"));
    }
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        if ip != "0.0.0.0" && ip != "::" && ip != "127.0.0.1" {
            return Err(HelperError::InvalidHostsPayload(
                "hosts block may only map to 0.0.0.0, ::, or 127.0.0.1",
            ));
        }
        if parts.next().is_none() {
            return Err(HelperError::InvalidHostsPayload(
                "hosts lines must include a domain",
            ));
        }
    }
    Ok(())
}

pub fn plan_hosts_sinkhole(
    payload: &HostsPayload,
    elevation_available: bool,
) -> Result<HostsPlan, HelperError> {
    validate_hosts_block(&payload.block)?;
    let hosts_path = default_hosts_path();
    let existing = fs::read_to_string(&hosts_path).unwrap_or_default();
    let already = hosts_contains_mask_block(&existing);
    let merged = merge_hosts_sinkhole(&existing, &payload.block);
    let domain_lines = payload
        .block
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count() as u32;
    let backup_path = backup_path_for(&hosts_path);
    let live = live_hosts_allowed();
    Ok(HostsPlan {
        hosts_path: hosts_path.display().to_string(),
        backup_path: backup_path.display().to_string(),
        already_applied: already,
        domain_lines,
        preview: merged,
        detail: format!(
            "Plan merges Mask Tracker DNS block ({HOSTS_BEGIN_MARKER} … {HOSTS_END_MARKER}) into {}. already_applied={already}. Live write requires elevation + {LIVE_HOSTS_ENV}=1. elevated={elevation_available} live_gate={live}.",
            hosts_path.display()
        ),
        requires_elevation: true,
        live_gate_enabled: live,
    })
}

/// Apply hosts sinkhole. When `force_path` is set (tests), elevation/live gates are skipped.
pub fn apply_hosts_sinkhole(
    payload: &HostsPayload,
    elevation_available: bool,
    force_path: Option<&Path>,
) -> Result<HostsApplyOutcome, HelperError> {
    validate_hosts_block(&payload.block)?;
    let hosts_path = force_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_hosts_path);

    if force_path.is_none() {
        if !elevation_available {
            return Ok(HostsApplyOutcome {
                applied: false,
                hosts_path: hosts_path.display().to_string(),
                backup_path: None,
                system_dns_override: false,
                detail: "Hosts sinkhole apply unavailable without elevation. Plan-only; local DNS filter still works.".to_owned(),
                requires_elevation: true,
            });
        }
        if !live_hosts_allowed() {
            return Ok(HostsApplyOutcome {
                applied: false,
                hosts_path: hosts_path.display().to_string(),
                backup_path: None,
                system_dns_override: false,
                detail: format!(
                    "Elevation present but live hosts apply gated. Set {LIVE_HOSTS_ENV}=1 after explicit consent. Wrote no changes."
                ),
                requires_elevation: false,
            });
        }
    }

    let existing = fs::read_to_string(&hosts_path).unwrap_or_default();
    let merged = merge_hosts_sinkhole(&existing, &payload.block);
    let backup = write_backup(&hosts_path, &existing)?;
    atomic_write(&hosts_path, &merged)?;
    let _ = flush_dns_cache();

    Ok(HostsApplyOutcome {
        applied: true,
        hosts_path: hosts_path.display().to_string(),
        backup_path: Some(backup.display().to_string()),
        system_dns_override: true,
        detail: format!(
            "Applied Mask Tracker DNS hosts block to {}. Backup at {}. DNS cache flush attempted.",
            hosts_path.display(),
            backup.display()
        ),
        requires_elevation: false,
    })
}

pub fn rollback_hosts_sinkhole(
    elevation_available: bool,
    force_path: Option<&Path>,
) -> Result<HostsApplyOutcome, HelperError> {
    let hosts_path = force_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_hosts_path);

    if force_path.is_none() {
        if !elevation_available {
            return Ok(HostsApplyOutcome {
                applied: false,
                hosts_path: hosts_path.display().to_string(),
                backup_path: None,
                system_dns_override: false,
                detail: "Hosts rollback unavailable without elevation.".to_owned(),
                requires_elevation: true,
            });
        }
        if !live_hosts_allowed() {
            return Ok(HostsApplyOutcome {
                applied: false,
                hosts_path: hosts_path.display().to_string(),
                backup_path: None,
                system_dns_override: hosts_contains_mask_block(
                    &fs::read_to_string(&hosts_path).unwrap_or_default(),
                ),
                detail: format!(
                    "Elevation present but live hosts rollback gated. Set {LIVE_HOSTS_ENV}=1."
                ),
                requires_elevation: false,
            });
        }
    }

    let existing = fs::read_to_string(&hosts_path).unwrap_or_default();
    if !hosts_contains_mask_block(&existing) {
        return Ok(HostsApplyOutcome {
            applied: false,
            hosts_path: hosts_path.display().to_string(),
            backup_path: None,
            system_dns_override: false,
            detail: "No Mask Tracker DNS hosts block present; nothing to roll back.".to_owned(),
            requires_elevation: false,
        });
    }
    let stripped = strip_hosts_sinkhole(&existing);
    let backup = write_backup(&hosts_path, &existing)?;
    atomic_write(&hosts_path, &stripped)?;
    let _ = flush_dns_cache();

    Ok(HostsApplyOutcome {
        applied: true,
        hosts_path: hosts_path.display().to_string(),
        backup_path: Some(backup.display().to_string()),
        system_dns_override: false,
        detail: format!(
            "Removed Mask Tracker DNS hosts block from {}. Backup at {}.",
            hosts_path.display(),
            backup.display()
        ),
        requires_elevation: false,
    })
}

fn backup_path_for(hosts_path: &Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    hosts_path.with_extension(format!("mdm-backup-{stamp}"))
}

fn write_backup(hosts_path: &Path, contents: &str) -> Result<PathBuf, HelperError> {
    let backup = backup_path_for(hosts_path);
    fs::write(&backup, contents)
        .map_err(|_| HelperError::Backend("failed to write hosts backup"))?;
    Ok(backup)
}

fn atomic_write(path: &Path, contents: &str) -> Result<(), HelperError> {
    let parent = path
        .parent()
        .ok_or(HelperError::Backend("hosts path has no parent"))?;
    let tmp = parent.join(format!(
        ".mdm-hosts-tmp-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::write(&tmp, contents)
        .map_err(|_| HelperError::Backend("failed to write temp hosts file"))?;
    fs::rename(&tmp, path).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        match error.kind() {
            io::ErrorKind::PermissionDenied => HelperError::ElevationRequired,
            _ => HelperError::Backend("failed to replace hosts file"),
        }
    })?;
    Ok(())
}

fn flush_dns_cache() -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("dscacheutil").args(["-flushcache"]).status();
        let _ = Command::new("killall")
            .args(["-HUP", "mDNSResponder"])
            .status();
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("resolvectl").args(["flush-caches"]).status();
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("ipconfig").arg("/flushdns").status();
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metadata_mask_blocklist::default_lab_engine;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_hosts() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("mdm-hosts-test-{stamp}"))
    }

    #[test]
    fn apply_and_rollback_round_trip_on_temp_hosts() {
        let path = temp_hosts();
        fs::write(&path, "127.0.0.1 localhost\n").expect("seed");
        let block = default_lab_engine().render_hosts_sinkhole_block();
        let payload = HostsPayload { block };

        let applied = apply_hosts_sinkhole(&payload, false, Some(&path)).expect("apply");
        assert!(applied.applied);
        assert!(applied.system_dns_override);
        let after = fs::read_to_string(&path).expect("read");
        assert!(hosts_contains_mask_block(&after));
        assert!(after.contains("localhost"));

        let rolled = rollback_hosts_sinkhole(false, Some(&path)).expect("rollback");
        assert!(rolled.applied);
        assert!(!rolled.system_dns_override);
        let final_text = fs::read_to_string(&path).expect("read final");
        assert!(!hosts_contains_mask_block(&final_text));
        assert!(final_text.contains("localhost"));

        let _ = fs::remove_file(&path);
        if let Some(backup) = applied.backup_path {
            let _ = fs::remove_file(backup);
        }
        if let Some(backup) = rolled.backup_path {
            let _ = fs::remove_file(backup);
        }
    }

    #[test]
    fn rejects_unsafe_hosts_ips() {
        let bad = format!("{HOSTS_BEGIN_MARKER}\n1.2.3.4 evil.test\n{HOSTS_END_MARKER}\n");
        assert!(validate_hosts_block(&bad).is_err());
    }

    #[test]
    fn live_apply_without_gate_is_honest() {
        let _lock = crate::test_env::ENV_LOCK.lock().expect("env lock");
        env::remove_var(LIVE_HOSTS_ENV);
        let block = default_lab_engine().render_hosts_sinkhole_block();
        let payload = HostsPayload { block };
        let outcome = apply_hosts_sinkhole(&payload, true, None).expect("gated");
        assert!(!outcome.applied);
        assert!(outcome.detail.contains(LIVE_HOSTS_ENV));
    }
}
