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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsEngineMode {
    /// In-process lookups only; does not change OS DNS.
    Stub,
    /// User must follow OS steps; Mask does not own system DNS yet.
    Guided,
    /// Future privileged helper applies sinkhole at the system resolver.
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
        let signature_verified = false;
        TrackerDnsStatus {
            enabled,
            mode: if enabled {
                DnsEngineMode::Stub
            } else {
                DnsEngineMode::Guided
            },
            list_name: self.manifest.name.clone(),
            list_version: self.manifest.version,
            entry_count: self.manifest.entries.len() as u32,
            signature_verified,
            system_dns_override: false,
            detail: if enabled {
                "Local blocklist is loaded for stub lookups. System DNS override is not active yet (guided / pending privileged helper)."
                    .to_owned()
            } else {
                "Tracker DNS is off. Enabling loads the curated list without changing machine-wide DNS."
                    .to_owned()
            },
        }
    }

    #[must_use]
    pub fn manifest(&self) -> &BlocklistManifest {
        &self.manifest
    }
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
    use super::{default_lab_engine, BlocklistEngine};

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
}
