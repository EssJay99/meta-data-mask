use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Signed-manifest-ready blocklist. Signature verification lands with the
/// control-plane key material; unsigned local embeds are allowed in lab builds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlocklistManifest {
    pub version: u32,
    pub name: String,
    pub generated_at_unix: u64,
    pub entries: Vec<BlocklistEntry>,
    /// Reserved for Ed25519 over the canonical payload (base64 URL-safe).
    #[serde(default)]
    pub signature: Option<String>,
    /// Public key id that should verify `signature` once keys are issued.
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlocklistEntry {
    pub domain: String,
    pub category: BlocklistCategory,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistCategory {
    Analytics,
    Advertising,
    Telemetry,
    Fingerprinting,
    Malicious,
    Other,
}

/// Marker written into hosts files so Mask can detect / reverse its sinkhole.
pub const HOSTS_BEGIN_MARKER: &str = "# BEGIN Meta Data Mask Tracker DNS";
/// End marker for the Mask-managed hosts sinkhole block.
pub const HOSTS_END_MARKER: &str = "# END Meta Data Mask Tracker DNS";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsEngineMode {
    /// In-process lookups only; does not change OS DNS.
    Stub,
    /// Local UDP DNS filter is listening (typically 127.0.0.1:5353).
    LocalProxy,
    /// User must follow OS steps; Mask does not own system DNS yet.
    Guided,
    /// Privileged helper can apply hosts / system resolver changes.
    SystemPending,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrackerDnsStatus {
    pub enabled: bool,
    pub mode: DnsEngineMode,
    pub list_name: String,
    pub list_version: u32,
    pub entry_count: u32,
    pub signature_verified: bool,
    pub system_dns_override: bool,
    pub detail: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BlocklistError {
    #[error("blocklist JSON is malformed")]
    Malformed,
    #[error("blocklist version is unsupported")]
    UnsupportedVersion,
}

#[derive(Clone, Debug)]
pub struct BlocklistEngine {
    manifest: BlocklistManifest,
    domains: HashSet<String>,
}

impl BlocklistEngine {
    pub fn from_manifest(manifest: BlocklistManifest) -> Result<Self, BlocklistError> {
        if manifest.version == 0 {
            return Err(BlocklistError::UnsupportedVersion);
        }
        let domains = manifest
            .entries
            .iter()
            .map(|entry| normalize_domain(&entry.domain))
            .collect();
        Ok(Self { manifest, domains })
    }

    pub fn from_json(json: &str) -> Result<Self, BlocklistError> {
        let manifest: BlocklistManifest =
            serde_json::from_str(json).map_err(|_| BlocklistError::Malformed)?;
        Self::from_manifest(manifest)
    }

    #[must_use]
    pub fn is_blocked(&self, host: &str) -> bool {
        let mut current = normalize_domain(host);
        loop {
            if self.domains.contains(&current) {
                return true;
            }
            let Some((_, rest)) = current.split_once('.') else {
                return false;
            };
            if !rest.contains('.') {
                return false;
            }
            current = rest.to_owned();
        }
    }

    #[must_use]
    pub fn status(&self, enabled: bool) -> TrackerDnsStatus {
        self.status_with_mode(
            enabled,
            if enabled {
                DnsEngineMode::Stub
            } else {
                DnsEngineMode::Guided
            },
            false,
            None,
        )
    }

    #[must_use]
    pub fn status_with_mode(
        &self,
        enabled: bool,
        mode: DnsEngineMode,
        system_dns_override: bool,
        detail_override: Option<String>,
    ) -> TrackerDnsStatus {
        let detail = detail_override.unwrap_or_else(|| match (enabled, mode) {
            (false, _) => {
                "Tracker DNS is off. Enable it to start a local sinkhole filter on this machine."
                    .to_owned()
            }
            (_, DnsEngineMode::LocalProxy) => {
                "Local DNS filter is running. Point this device (or a browser profile) at the filter address for blocking; system-wide DNS still needs guided setup or an elevated hosts apply."
                    .to_owned()
            }
            (_, DnsEngineMode::Stub) => {
                "Blocklist is loaded for lookups only. Start the local filter for real blocking."
                    .to_owned()
            }
            (_, DnsEngineMode::Guided) => {
                "Follow guided OS DNS / hosts steps. Mask has not changed system DNS yet."
                    .to_owned()
            }
            (_, DnsEngineMode::SystemPending) => {
                "System-wide sinkhole requires a consented elevated helper apply (hosts or resolver)."
                    .to_owned()
            }
        });

        TrackerDnsStatus {
            enabled,
            mode,
            list_name: self.manifest.name.clone(),
            list_version: self.manifest.version,
            entry_count: self.manifest.entries.len() as u32,
            signature_verified: false,
            system_dns_override,
            detail,
        }
    }

    #[must_use]
    pub fn manifest(&self) -> &BlocklistManifest {
        &self.manifest
    }

    /// Domains suitable for a reversible hosts-file sinkhole (`0.0.0.0` / `::`).
    #[must_use]
    pub fn hosts_sinkhole_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .manifest
            .entries
            .iter()
            .map(|entry| normalize_domain(&entry.domain))
            .collect();
        domains.sort();
        domains.dedup();
        domains
    }

    /// Render a reversible hosts-file block for this manifest.
    #[must_use]
    pub fn render_hosts_sinkhole_block(&self) -> String {
        let mut out = String::new();
        out.push_str(HOSTS_BEGIN_MARKER);
        out.push('\n');
        out.push_str("# Managed by Meta Data Mask. Do not edit by hand.\n");
        for domain in self.hosts_sinkhole_domains() {
            out.push_str("0.0.0.0 ");
            out.push_str(&domain);
            out.push('\n');
            out.push_str(":: ");
            out.push_str(&domain);
            out.push('\n');
        }
        out.push_str(HOSTS_END_MARKER);
        out.push('\n');
        out
    }
}

/// True when hosts contents already contain a Mask Tracker DNS block.
#[must_use]
pub fn hosts_contains_mask_block(hosts: &str) -> bool {
    hosts.contains(HOSTS_BEGIN_MARKER) && hosts.contains(HOSTS_END_MARKER)
}

/// Insert or replace the Mask Tracker DNS block inside hosts file contents.
#[must_use]
pub fn merge_hosts_sinkhole(existing: &str, block: &str) -> String {
    let stripped = strip_hosts_sinkhole(existing);
    let mut merged = stripped.trim_end().to_owned();
    if !merged.is_empty() {
        merged.push('\n');
    }
    merged.push('\n');
    merged.push_str(block.trim_end());
    merged.push('\n');
    merged
}

/// Remove the Mask Tracker DNS block from hosts file contents.
#[must_use]
pub fn strip_hosts_sinkhole(existing: &str) -> String {
    let Some(start) = existing.find(HOSTS_BEGIN_MARKER) else {
        return existing.to_owned();
    };
    let after_start = &existing[start..];
    let end_rel = after_start
        .find(HOSTS_END_MARKER)
        .map(|idx| idx + HOSTS_END_MARKER.len())
        .unwrap_or(after_start.len());
    let mut end = start + end_rel;
    while end < existing.len()
        && (existing.as_bytes()[end] == b'\n' || existing.as_bytes()[end] == b'\r')
    {
        end += 1;
    }
    let mut out = String::new();
    out.push_str(&existing[..start]);
    out.push_str(&existing[end..]);
    out
}

#[must_use]
pub fn embedded_lab_blocklist_json() -> &'static str {
    include_str!("../data/blocklist.v1.json")
}

#[must_use]
pub fn default_lab_engine() -> BlocklistEngine {
    BlocklistEngine::from_json(embedded_lab_blocklist_json())
        .expect("embedded lab blocklist must parse")
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{
        default_lab_engine, hosts_contains_mask_block, merge_hosts_sinkhole, strip_hosts_sinkhole,
        BlocklistEngine,
    };

    #[test]
    fn blocks_exact_and_subdomains() {
        let engine = default_lab_engine();
        assert!(engine.is_blocked("google-analytics.com"));
        assert!(engine.is_blocked("www.google-analytics.com"));
        assert!(!engine.is_blocked("example.com"));
    }

    #[test]
    fn rejects_bad_json() {
        assert!(BlocklistEngine::from_json("{").is_err());
    }

    #[test]
    fn hosts_block_round_trips() {
        let engine = default_lab_engine();
        let block = engine.render_hosts_sinkhole_block();
        assert!(hosts_contains_mask_block(&block));
        let merged = merge_hosts_sinkhole("127.0.0.1 localhost\n", &block);
        assert!(merged.contains("localhost"));
        assert!(hosts_contains_mask_block(&merged));
        let stripped = strip_hosts_sinkhole(&merged);
        assert!(!hosts_contains_mask_block(&stripped));
        assert!(stripped.contains("localhost"));
    }
}
