use std::collections::HashSet;
use std::env;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Signed-manifest-ready blocklist. Unsigned lab embeds are allowed with
/// `signature_verified: false`. Present signatures must verify against trust.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlocklistManifest {
    pub version: u32,
    pub name: String,
    pub generated_at_unix: u64,
    pub entries: Vec<BlocklistEntry>,
    /// Ed25519 signature over the canonical payload (base64 URL-safe, no pad).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Public key fingerprint (`aa:bb:…`) that should verify `signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlocklistEntry {
    pub domain: String,
    pub category: BlocklistCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Env: hex Ed25519 public key used to verify signed manifests.
pub const BLOCKLIST_PUBLIC_KEY_ENV: &str = "MDM_BLOCKLIST_PUBLIC_KEY";
/// Env: when `1`, refuse unsigned manifests.
pub const BLOCKLIST_REQUIRE_SIGNATURE_ENV: &str = "MDM_BLOCKLIST_REQUIRE_SIGNATURE";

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
    #[error("blocklist signature is invalid")]
    InvalidSignature,
    #[error("blocklist key id is unknown")]
    UnknownKeyId,
    #[error("signed blocklist requires a trusted public key")]
    MissingTrust,
    #[error("unsigned blocklist is not allowed under current policy")]
    SignatureRequired,
    #[error("blocklist public key is malformed")]
    MalformedPublicKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedBlocklistKey {
    pub key: [u8; 32],
    pub kid: String,
}

impl TrustedBlocklistKey {
    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            kid: public_key_fingerprint(&key),
            key,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlocklistTrust {
    pub current: TrustedBlocklistKey,
}

impl BlocklistTrust {
    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            current: TrustedBlocklistKey::from_key(key),
        }
    }

    pub fn from_hex(value: &str) -> Result<Self, BlocklistError> {
        Ok(Self::from_key(parse_public_key_hex(value)?))
    }

    /// Load trust from `MDM_BLOCKLIST_PUBLIC_KEY` when set.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let value = env::var(BLOCKLIST_PUBLIC_KEY_ENV).ok()?;
        Self::from_hex(&value).ok()
    }
}

/// Canonical body signed by issuers. `signature` is never included.
#[derive(Clone, Debug, Serialize)]
struct CanonicalSigningBody<'a> {
    version: u32,
    name: &'a str,
    generated_at_unix: u64,
    key_id: &'a str,
    entries: Vec<&'a BlocklistEntry>,
}

#[must_use]
pub fn public_key_fingerprint(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn parse_public_key_hex(value: &str) -> Result<[u8; 32], BlocklistError> {
    let cleaned = value.trim().replace([':', ' ', '-'], "");
    if cleaned.len() != 64 {
        return Err(BlocklistError::MalformedPublicKey);
    }
    let mut bytes = [0_u8; 32];
    for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk).map_err(|_| BlocklistError::MalformedPublicKey)?;
        bytes[index] =
            u8::from_str_radix(hex, 16).map_err(|_| BlocklistError::MalformedPublicKey)?;
    }
    Ok(bytes)
}

#[must_use]
pub fn require_signature_from_env() -> bool {
    env::var_os(BLOCKLIST_REQUIRE_SIGNATURE_ENV).is_some_and(|value| value == "1")
}

fn sorted_entry_refs(entries: &[BlocklistEntry]) -> Vec<&BlocklistEntry> {
    let mut refs: Vec<&BlocklistEntry> = entries.iter().collect();
    refs.sort_by(|left, right| {
        normalize_domain(&left.domain).cmp(&normalize_domain(&right.domain))
    });
    refs
}

/// Deterministic UTF-8 JSON bytes that issuers sign (no `signature` field).
pub fn canonical_signing_bytes(manifest: &BlocklistManifest) -> Result<Vec<u8>, BlocklistError> {
    let key_id = manifest
        .key_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(BlocklistError::Malformed)?;
    let body = CanonicalSigningBody {
        version: manifest.version,
        name: &manifest.name,
        generated_at_unix: manifest.generated_at_unix,
        key_id,
        entries: sorted_entry_refs(&manifest.entries),
    };
    serde_json::to_vec(&body).map_err(|_| BlocklistError::Malformed)
}

pub fn verify_manifest_signature(
    manifest: &BlocklistManifest,
    trust: &BlocklistTrust,
) -> Result<(), BlocklistError> {
    let signature_b64 = manifest
        .signature
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(BlocklistError::Malformed)?;
    let key_id = manifest
        .key_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(BlocklistError::Malformed)?;
    if key_id != trust.current.kid {
        return Err(BlocklistError::UnknownKeyId);
    }
    let payload = canonical_signing_bytes(manifest)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| BlocklistError::Malformed)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| BlocklistError::Malformed)?;
    let verifying_key = VerifyingKey::from_bytes(&trust.current.key)
        .map_err(|_| BlocklistError::MalformedPublicKey)?;
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| BlocklistError::InvalidSignature)?;
    Ok(())
}

/// Resolve verification policy for a parsed manifest.
pub fn evaluate_manifest_trust(
    manifest: &BlocklistManifest,
    trust: Option<&BlocklistTrust>,
    require_signature: bool,
) -> Result<bool, BlocklistError> {
    let has_signature = manifest
        .signature
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    if !has_signature {
        if require_signature {
            return Err(BlocklistError::SignatureRequired);
        }
        return Ok(false);
    }
    let Some(trust) = trust else {
        return Err(BlocklistError::MissingTrust);
    };
    verify_manifest_signature(manifest, trust)?;
    Ok(true)
}

#[derive(Clone, Debug)]
pub struct BlocklistEngine {
    manifest: BlocklistManifest,
    domains: HashSet<String>,
    signature_verified: bool,
}

impl BlocklistEngine {
    pub fn from_manifest(manifest: BlocklistManifest) -> Result<Self, BlocklistError> {
        Self::from_manifest_with_trust(manifest, BlocklistTrust::from_env().as_ref())
    }

    pub fn from_manifest_with_trust(
        manifest: BlocklistManifest,
        trust: Option<&BlocklistTrust>,
    ) -> Result<Self, BlocklistError> {
        if manifest.version == 0 {
            return Err(BlocklistError::UnsupportedVersion);
        }
        let signature_verified =
            evaluate_manifest_trust(&manifest, trust, require_signature_from_env())?;
        let domains = manifest
            .entries
            .iter()
            .map(|entry| normalize_domain(&entry.domain))
            .collect();
        Ok(Self {
            manifest,
            domains,
            signature_verified,
        })
    }

    pub fn from_json(json: &str) -> Result<Self, BlocklistError> {
        Self::from_json_with_trust(json, BlocklistTrust::from_env().as_ref())
    }

    pub fn from_json_with_trust(
        json: &str,
        trust: Option<&BlocklistTrust>,
    ) -> Result<Self, BlocklistError> {
        let manifest: BlocklistManifest =
            serde_json::from_str(json).map_err(|_| BlocklistError::Malformed)?;
        Self::from_manifest_with_trust(manifest, trust)
    }

    #[must_use]
    pub fn signature_verified(&self) -> bool {
        self.signature_verified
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
        let detail = detail_override.unwrap_or_else(|| {
            let signature_note = if self.signature_verified {
                " Blocklist signature verified."
            } else {
                " Blocklist signature not verified (lab unsigned or no trusted key)."
            };
            match (enabled, mode) {
            (false, _) => {
                "Tracker DNS is off. Enable it to start a local sinkhole filter on this machine."
                    .to_owned()
            }
            (_, DnsEngineMode::LocalProxy) => {
                format!(
                    "Local DNS filter is running. Point this device (or a browser profile) at the filter address for blocking; system-wide DNS still needs guided setup or an elevated hosts apply.{signature_note}"
                )
            }
            (_, DnsEngineMode::Stub) => {
                format!(
                    "Blocklist is loaded for lookups only. Start the local filter for real blocking.{signature_note}"
                )
            }
            (_, DnsEngineMode::Guided) => {
                format!(
                    "Follow guided OS DNS / hosts steps. Mask has not changed system DNS yet.{signature_note}"
                )
            }
            (_, DnsEngineMode::SystemPending) => {
                format!(
                    "System-wide sinkhole requires a consented elevated helper apply (hosts or resolver).{signature_note}"
                )
            }
        }});

        TrackerDnsStatus {
            enabled,
            mode,
            list_name: self.manifest.name.clone(),
            list_version: self.manifest.version,
            entry_count: self.manifest.entries.len() as u32,
            signature_verified: self.signature_verified,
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
    // Lab embed is intentionally unsigned; never invent a verified claim.
    BlocklistEngine::from_json_with_trust(embedded_lab_blocklist_json(), None)
        .expect("embedded lab blocklist must parse")
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Offline signing helpers. Desktop must not enable the `issuance` feature.
#[cfg(feature = "issuance")]
pub mod issuance {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    pub fn sign_manifest(
        signing_key: &SigningKey,
        mut manifest: BlocklistManifest,
    ) -> Result<BlocklistManifest, BlocklistError> {
        let kid = public_key_fingerprint(signing_key.verifying_key().as_bytes());
        manifest.key_id = Some(kid);
        manifest.signature = None;
        let payload = canonical_signing_bytes(&manifest)?;
        let signature = signing_key.sign(&payload);
        manifest.signature = Some(URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_manifest() -> BlocklistManifest {
        BlocklistManifest {
            version: 1,
            name: "test-list".to_owned(),
            generated_at_unix: 1_700_000_000,
            entries: vec![
                BlocklistEntry {
                    domain: "b.example".to_owned(),
                    category: BlocklistCategory::Analytics,
                    note: None,
                },
                BlocklistEntry {
                    domain: "a.example".to_owned(),
                    category: BlocklistCategory::Advertising,
                    note: Some("note".to_owned()),
                },
            ],
            signature: None,
            key_id: None,
        }
    }

    fn sign_for_test(
        signing_key: &SigningKey,
        mut manifest: BlocklistManifest,
    ) -> BlocklistManifest {
        let kid = public_key_fingerprint(signing_key.verifying_key().as_bytes());
        manifest.key_id = Some(kid);
        manifest.signature = None;
        let payload = canonical_signing_bytes(&manifest).expect("canonical");
        let signature = signing_key.sign(&payload);
        manifest.signature = Some(URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        manifest
    }

    #[test]
    fn blocks_exact_and_subdomains() {
        let engine = default_lab_engine();
        assert!(engine.is_blocked("google-analytics.com"));
        assert!(engine.is_blocked("www.google-analytics.com"));
        assert!(!engine.is_blocked("example.com"));
        assert!(!engine.signature_verified());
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

    #[test]
    fn verifies_signed_manifest() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let trust = BlocklistTrust::from_key(*signing_key.verifying_key().as_bytes());
        let signed = sign_for_test(&signing_key, sample_manifest());
        let engine =
            BlocklistEngine::from_manifest_with_trust(signed, Some(&trust)).expect("verify");
        assert!(engine.signature_verified());
        assert!(engine.is_blocked("a.example"));
    }

    #[test]
    fn rejects_tampered_signed_manifest() {
        let signing_key = SigningKey::from_bytes(&[9_u8; 32]);
        let trust = BlocklistTrust::from_key(*signing_key.verifying_key().as_bytes());
        let mut signed = sign_for_test(&signing_key, sample_manifest());
        signed.entries.push(BlocklistEntry {
            domain: "evil.example".to_owned(),
            category: BlocklistCategory::Malicious,
            note: None,
        });
        assert_eq!(
            BlocklistEngine::from_manifest_with_trust(signed, Some(&trust)).expect_err("reject"),
            BlocklistError::InvalidSignature
        );
    }

    #[test]
    fn rejects_wrong_key_id() {
        let signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let other = SigningKey::from_bytes(&[12_u8; 32]);
        let trust = BlocklistTrust::from_key(*other.verifying_key().as_bytes());
        let signed = sign_for_test(&signing_key, sample_manifest());
        assert_eq!(
            BlocklistEngine::from_manifest_with_trust(signed, Some(&trust)).expect_err("reject"),
            BlocklistError::UnknownKeyId
        );
    }

    #[test]
    fn signed_without_trust_is_rejected() {
        let signing_key = SigningKey::from_bytes(&[13_u8; 32]);
        let signed = sign_for_test(&signing_key, sample_manifest());
        assert_eq!(
            BlocklistEngine::from_manifest_with_trust(signed, None).expect_err("reject"),
            BlocklistError::MissingTrust
        );
    }

    #[test]
    fn unsigned_lab_stays_unverified() {
        let engine =
            BlocklistEngine::from_manifest_with_trust(sample_manifest(), None).expect("unsigned");
        assert!(!engine.signature_verified());
        assert!(!engine.status(true).signature_verified);
    }

    #[test]
    fn canonical_bytes_are_stable_under_entry_reorder() {
        let mut left = sample_manifest();
        left.key_id = Some("aa:bb".to_owned());
        let mut right = left.clone();
        right.entries.reverse();
        assert_eq!(
            canonical_signing_bytes(&left).expect("left"),
            canonical_signing_bytes(&right).expect("right")
        );
    }
}
