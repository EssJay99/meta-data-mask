use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const LICENSE_VERSION: u8 = 1;
pub const PRODUCT_ID: &str = "metadata-mask";
pub const DEFAULT_DEVICE_LIMIT: u8 = 3;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LicenseClaims {
    pub version: u8,
    pub license_id: Uuid,
    pub product: String,
    pub issued_at_unix: u64,
    pub device_limit: u8,
    /// Optional issuer key id. Prefer the short public-key fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl LicenseClaims {
    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.version == LICENSE_VERSION && self.product == PRODUCT_ID && self.device_limit > 0
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LicenseEnvelope {
    pub payload: String,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedPublicKey {
    pub key: [u8; 32],
    pub kid: String,
}

impl TrustedPublicKey {
    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        let kid = public_key_fingerprint(&key);
        Self { key, kid }
    }

    #[must_use]
    pub fn with_kid(key: [u8; 32], kid: impl Into<String>) -> Self {
        Self {
            key,
            kid: kid.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreviousKeyTrust {
    pub key: TrustedPublicKey,
    /// Inclusive unix timestamp. After this instant, previous-key signatures are rejected.
    pub valid_until_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LicenseTrustSet {
    pub current: TrustedPublicKey,
    pub previous: Option<PreviousKeyTrust>,
}

impl LicenseTrustSet {
    #[must_use]
    pub fn current_only(key: [u8; 32]) -> Self {
        Self {
            current: TrustedPublicKey::from_key(key),
            previous: None,
        }
    }

    #[must_use]
    pub fn with_previous(current: [u8; 32], previous: [u8; 32], valid_until_unix: u64) -> Self {
        Self {
            current: TrustedPublicKey::from_key(current),
            previous: Some(PreviousKeyTrust {
                key: TrustedPublicKey::from_key(previous),
                valid_until_unix,
            }),
        }
    }

    #[must_use]
    pub fn previous_accepted_at(&self, now_unix: u64) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|previous| now_unix <= previous.valid_until_unix)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedLicense {
    pub claims: LicenseClaims,
    pub matched_kid: String,
    pub matched_current: bool,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum LicenseError {
    #[error("license text is malformed")]
    Malformed,
    #[error("license signature is invalid")]
    InvalidSignature,
    #[error("license claims are unsupported")]
    UnsupportedClaims,
    #[error("device limit must be greater than zero")]
    InvalidDeviceLimit,
    #[error("license key id is unknown")]
    UnknownKeyId,
    #[error("previous issuer key is outside the rotation window")]
    RotationWindowExpired,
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

pub fn parse_public_key_hex(value: &str) -> Result<[u8; 32], LicenseError> {
    let cleaned = value.trim().replace([':', ' ', '-'], "");
    if cleaned.len() != 64 {
        return Err(LicenseError::Malformed);
    }
    let mut bytes = [0_u8; 32];
    for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk).map_err(|_| LicenseError::Malformed)?;
        bytes[index] = u8::from_str_radix(hex, 16).map_err(|_| LicenseError::Malformed)?;
    }
    Ok(bytes)
}

pub fn verify_license(
    encoded_license: &str,
    public_key: &[u8; 32],
) -> Result<LicenseClaims, LicenseError> {
    verify_license_against_trust(
        encoded_license,
        &LicenseTrustSet::current_only(*public_key),
        u64::MAX,
    )
    .map(|verified| verified.claims)
}

pub fn verify_license_against_trust(
    encoded_license: &str,
    trust: &LicenseTrustSet,
    now_unix: u64,
) -> Result<VerifiedLicense, LicenseError> {
    let envelope: LicenseEnvelope =
        serde_json::from_str(encoded_license).map_err(|_| LicenseError::Malformed)?;
    let payload = URL_SAFE_NO_PAD
        .decode(&envelope.payload)
        .map_err(|_| LicenseError::Malformed)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .map_err(|_| LicenseError::Malformed)?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| LicenseError::Malformed)?;
    let claims: LicenseClaims =
        serde_json::from_slice(&payload).map_err(|_| LicenseError::Malformed)?;
    if !claims.is_supported() {
        return Err(LicenseError::UnsupportedClaims);
    }

    let candidates = candidate_keys(trust, claims.kid.as_deref(), now_unix)?;
    for candidate in candidates {
        let verifying_key =
            VerifyingKey::from_bytes(&candidate.key.key).map_err(|_| LicenseError::Malformed)?;
        if verifying_key.verify(&payload, &signature).is_ok() {
            if !candidate.is_current {
                let Some(previous) = trust.previous.as_ref() else {
                    return Err(LicenseError::InvalidSignature);
                };
                if now_unix > previous.valid_until_unix {
                    return Err(LicenseError::RotationWindowExpired);
                }
            }
            return Ok(VerifiedLicense {
                claims,
                matched_kid: candidate.key.kid.clone(),
                matched_current: candidate.is_current,
            });
        }
    }

    if let Some(previous) = trust.previous.as_ref() {
        if now_unix > previous.valid_until_unix
            && signature_matches(&payload, &signature, &previous.key.key)
        {
            return Err(LicenseError::RotationWindowExpired);
        }
    }

    Err(LicenseError::InvalidSignature)
}

struct CandidateKey<'a> {
    key: &'a TrustedPublicKey,
    is_current: bool,
}

fn candidate_keys<'a>(
    trust: &'a LicenseTrustSet,
    claimed_kid: Option<&str>,
    now_unix: u64,
) -> Result<Vec<CandidateKey<'a>>, LicenseError> {
    if let Some(kid) = claimed_kid {
        if kid == trust.current.kid {
            return Ok(vec![CandidateKey {
                key: &trust.current,
                is_current: true,
            }]);
        }
        if let Some(previous) = trust.previous.as_ref() {
            if kid == previous.key.kid {
                if now_unix > previous.valid_until_unix {
                    return Err(LicenseError::RotationWindowExpired);
                }
                return Ok(vec![CandidateKey {
                    key: &previous.key,
                    is_current: false,
                }]);
            }
        }
        return Err(LicenseError::UnknownKeyId);
    }

    let mut candidates = vec![CandidateKey {
        key: &trust.current,
        is_current: true,
    }];
    if let Some(previous) = trust.previous.as_ref() {
        if now_unix <= previous.valid_until_unix {
            candidates.push(CandidateKey {
                key: &previous.key,
                is_current: false,
            });
        }
    }
    Ok(candidates)
}

fn signature_matches(payload: &[u8], signature: &Signature, public_key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(public_key)
        .ok()
        .is_some_and(|key| key.verify(payload, signature).is_ok())
}

#[cfg(feature = "issuance")]
mod issuance {
    use super::{
        public_key_fingerprint, LicenseClaims, LicenseEnvelope, LicenseError, LICENSE_VERSION,
        PRODUCT_ID,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use uuid::Uuid;

    pub fn issue_signed_license(
        signing_key: &SigningKey,
        issued_at_unix: u64,
        device_limit: u8,
    ) -> Result<(LicenseClaims, String), LicenseError> {
        if device_limit == 0 {
            return Err(LicenseError::InvalidDeviceLimit);
        }
        let kid = public_key_fingerprint(signing_key.verifying_key().as_bytes());
        let claims = LicenseClaims {
            version: LICENSE_VERSION,
            license_id: Uuid::new_v4(),
            product: PRODUCT_ID.to_owned(),
            issued_at_unix,
            device_limit,
            kid: Some(kid),
        };
        let encoded = sign_claims(signing_key, &claims)?;
        Ok((claims, encoded))
    }

    pub fn sign_claims(
        signing_key: &SigningKey,
        claims: &LicenseClaims,
    ) -> Result<String, LicenseError> {
        if !claims.is_supported() {
            return Err(LicenseError::UnsupportedClaims);
        }
        let payload = serde_json::to_vec(claims).map_err(|_| LicenseError::Malformed)?;
        let signature = signing_key.sign(&payload);
        serde_json::to_string(&LicenseEnvelope {
            payload: URL_SAFE_NO_PAD.encode(payload),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
        .map_err(|_| LicenseError::Malformed)
    }
}

#[cfg(feature = "issuance")]
pub use issuance::{issue_signed_license, sign_claims};

#[cfg(test)]
mod tests {
    use super::{
        parse_public_key_hex, public_key_fingerprint, verify_license, verify_license_against_trust,
        LicenseClaims, LicenseEnvelope, LicenseError, LicenseTrustSet, PRODUCT_ID,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use uuid::Uuid;

    fn signed_license(claims: &LicenseClaims, signing_key: &SigningKey) -> String {
        let payload = serde_json::to_vec(claims).expect("serialize claims");
        let signature = signing_key.sign(&payload);
        serde_json::to_string(&LicenseEnvelope {
            payload: URL_SAFE_NO_PAD.encode(payload),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
        .expect("serialize envelope")
    }

    fn sample_claims(kid: Option<String>) -> LicenseClaims {
        LicenseClaims {
            version: 1,
            license_id: Uuid::nil(),
            product: PRODUCT_ID.to_owned(),
            issued_at_unix: 1_754_582_400,
            device_limit: 3,
            kid,
        }
    }

    #[test]
    fn verifies_signed_perpetual_license_offline() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let claims = sample_claims(None);
        let encoded = signed_license(&claims, &signing_key);

        let verified = verify_license(&encoded, signing_key.verifying_key().as_bytes())
            .expect("valid signature");
        assert_eq!(verified, claims);
    }

    #[test]
    fn accepts_current_key_in_trust_set() {
        let current = SigningKey::from_bytes(&[21_u8; 32]);
        let previous = SigningKey::from_bytes(&[22_u8; 32]);
        let claims = sample_claims(Some(public_key_fingerprint(
            current.verifying_key().as_bytes(),
        )));
        let encoded = signed_license(&claims, &current);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            2_000,
        );

        let verified =
            verify_license_against_trust(&encoded, &trust, 1_500).expect("current key accepts");
        assert!(verified.matched_current);
        assert_eq!(verified.matched_kid, trust.current.kid);
    }

    #[test]
    fn accepts_previous_key_during_rotation_window() {
        let current = SigningKey::from_bytes(&[31_u8; 32]);
        let previous = SigningKey::from_bytes(&[32_u8; 32]);
        let claims = sample_claims(Some(public_key_fingerprint(
            previous.verifying_key().as_bytes(),
        )));
        let encoded = signed_license(&claims, &previous);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            2_000,
        );

        let verified =
            verify_license_against_trust(&encoded, &trust, 2_000).expect("window still open");
        assert!(!verified.matched_current);
        assert_eq!(
            verified.matched_kid,
            trust.previous.as_ref().unwrap().key.kid
        );
    }

    #[test]
    fn rejects_previous_key_after_rotation_window() {
        let current = SigningKey::from_bytes(&[41_u8; 32]);
        let previous = SigningKey::from_bytes(&[42_u8; 32]);
        let claims = sample_claims(Some(public_key_fingerprint(
            previous.verifying_key().as_bytes(),
        )));
        let encoded = signed_license(&claims, &previous);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            2_000,
        );

        assert_eq!(
            verify_license_against_trust(&encoded, &trust, 2_001),
            Err(LicenseError::RotationWindowExpired)
        );
    }

    #[test]
    fn rejects_unknown_signing_key() {
        let current = SigningKey::from_bytes(&[51_u8; 32]);
        let previous = SigningKey::from_bytes(&[52_u8; 32]);
        let unknown = SigningKey::from_bytes(&[53_u8; 32]);
        let claims = sample_claims(None);
        let encoded = signed_license(&claims, &unknown);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            9_999,
        );

        assert_eq!(
            verify_license_against_trust(&encoded, &trust, 1),
            Err(LicenseError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_unknown_kid_even_during_window() {
        let current = SigningKey::from_bytes(&[61_u8; 32]);
        let previous = SigningKey::from_bytes(&[62_u8; 32]);
        let claims = sample_claims(Some("ff:ff:ff:ff:ff:ff:ff:ff".to_owned()));
        let encoded = signed_license(&claims, &previous);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            9_999,
        );

        assert_eq!(
            verify_license_against_trust(&encoded, &trust, 1),
            Err(LicenseError::UnknownKeyId)
        );
    }

    #[test]
    fn rejects_tampered_license() {
        let signing_key = SigningKey::from_bytes(&[9_u8; 32]);
        let claims = sample_claims(None);
        let encoded = signed_license(&claims, &signing_key);
        let mut envelope: LicenseEnvelope =
            serde_json::from_str(&encoded).expect("parse test envelope");
        envelope.payload.push('A');
        let tampered = serde_json::to_string(&envelope).expect("serialize tampered envelope");

        assert!(matches!(
            verify_license(&tampered, signing_key.verifying_key().as_bytes()),
            Err(LicenseError::InvalidSignature | LicenseError::Malformed)
        ));
    }

    #[test]
    fn rejects_wrong_product() {
        let signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let claims = LicenseClaims {
            version: 1,
            license_id: Uuid::nil(),
            product: "metadata-mask-vpn".to_owned(),
            issued_at_unix: 1,
            device_limit: 3,
            kid: None,
        };
        let encoded = signed_license(&claims, &signing_key);

        assert!(matches!(
            verify_license(&encoded, signing_key.verifying_key().as_bytes()),
            Err(LicenseError::UnsupportedClaims)
        ));
    }

    #[test]
    fn accepts_legacy_previous_signature_without_kid_during_window() {
        let current = SigningKey::from_bytes(&[71_u8; 32]);
        let previous = SigningKey::from_bytes(&[72_u8; 32]);
        let claims = sample_claims(None);
        let encoded = signed_license(&claims, &previous);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            2_000,
        );

        let verified =
            verify_license_against_trust(&encoded, &trust, 1_500).expect("legacy previous ok");
        assert!(!verified.matched_current);
    }

    #[test]
    fn rejects_legacy_previous_signature_without_kid_after_window() {
        let current = SigningKey::from_bytes(&[81_u8; 32]);
        let previous = SigningKey::from_bytes(&[82_u8; 32]);
        let claims = sample_claims(None);
        let encoded = signed_license(&claims, &previous);
        let trust = LicenseTrustSet::with_previous(
            *current.verifying_key().as_bytes(),
            *previous.verifying_key().as_bytes(),
            2_000,
        );

        assert_eq!(
            verify_license_against_trust(&encoded, &trust, 2_001),
            Err(LicenseError::RotationWindowExpired)
        );
    }

    #[test]
    fn fingerprints_and_parses_public_keys() {
        let key = [0xab_u8; 32];
        let fingerprint = public_key_fingerprint(&key);
        assert_eq!(fingerprint.matches(':').count(), 7);
        let hex = key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(parse_public_key_hex(&hex).expect("parse hex"), key);
    }
}
