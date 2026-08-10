use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageMode {
    Product,
    Companion,
    Guided,
    Ecosystem,
    Limit,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShieldState {
    Protected,
    Attention,
    Unavailable,
    Unknown,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatDomain {
    Network,
    Browser,
    Files,
    Sensors,
    LocalNetwork,
    Platform,
    Identity,
    Communications,
    Economic,
    DataBrokers,
    ArtificialIntelligence,
    Biometrics,
    Mobility,
    SmartDevices,
    Health,
    Family,
    ManagedDevice,
    PhysicalAccess,
    Malware,
    SocialEngineering,
    SupplyChain,
    LegalCoercion,
    SideChannels,
    Availability,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShieldObservation {
    pub id: String,
    pub title: String,
    pub domain: ThreatDomain,
    pub coverage: CoverageMode,
    pub state: ShieldState,
    pub explanation: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PrivacyScore {
    pub verified: u16,
    pub measurable: u16,
    pub attention: u16,
    pub unavailable: u16,
    pub unknown: u16,
}

impl PrivacyScore {
    #[must_use]
    pub fn percent(self) -> Option<u8> {
        if self.measurable == 0 {
            return None;
        }

        Some(((u32::from(self.verified) * 100) / u32::from(self.measurable)) as u8)
    }
}

pub fn default_shield_observations() -> Vec<ShieldObservation> {
    vec![
        ShieldObservation {
            id: "file_scrub".to_owned(),
            title: "File Scrub".to_owned(),
            domain: ThreatDomain::Files,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Strip EXIF, GPS, and similar identity metadata before sharing."
                .to_owned(),
        },
        ShieldObservation {
            id: "tracker_dns".to_owned(),
            title: "Tracker DNS".to_owned(),
            domain: ThreatDomain::Network,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Block known analytics and telemetry destinations.".to_owned(),
        },
        ShieldObservation {
            id: "leak_guard".to_owned(),
            title: "Leak Guard".to_owned(),
            domain: ThreatDomain::Network,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Watch IP, DNS, IPv6, and WebRTC exposure.".to_owned(),
        },
        ShieldObservation {
            id: "sensor_privacy".to_owned(),
            title: "Sensor Privacy".to_owned(),
            domain: ThreatDomain::Sensors,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Audit camera, microphone, and location permissions.".to_owned(),
        },
        ShieldObservation {
            id: "clipboard_hygiene".to_owned(),
            title: "Clipboard Hygiene".to_owned(),
            domain: ThreatDomain::Platform,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Clear sensitive clipboard contents automatically.".to_owned(),
        },
        ShieldObservation {
            id: "lan_quiet".to_owned(),
            title: "LAN Quiet".to_owned(),
            domain: ThreatDomain::LocalNetwork,
            coverage: CoverageMode::Product,
            state: ShieldState::Unknown,
            explanation: "Reduce unnecessary local network discovery.".to_owned(),
        },
    ]
}

#[must_use]
pub fn calculate_privacy_score(observations: &[ShieldObservation]) -> PrivacyScore {
    let mut score = PrivacyScore {
        verified: 0,
        measurable: 0,
        attention: 0,
        unavailable: 0,
        unknown: 0,
    };

    for observation in observations {
        match observation.state {
            ShieldState::Protected => {
                score.verified = score.verified.saturating_add(1);
                score.measurable = score.measurable.saturating_add(1);
            }
            ShieldState::Attention => {
                score.attention = score.attention.saturating_add(1);
                score.measurable = score.measurable.saturating_add(1);
            }
            ShieldState::Unavailable => {
                score.unavailable = score.unavailable.saturating_add(1);
            }
            ShieldState::Unknown => {
                score.unknown = score.unknown.saturating_add(1);
            }
            ShieldState::NotApplicable => {}
        }
    }

    score
}

#[cfg(test)]
mod tests {
    use super::{
        calculate_privacy_score, CoverageMode, ShieldObservation, ShieldState, ThreatDomain,
    };

    fn observation(id: &str, state: ShieldState) -> ShieldObservation {
        ShieldObservation {
            id: id.to_owned(),
            title: id.to_owned(),
            domain: ThreatDomain::Network,
            coverage: CoverageMode::Product,
            state,
            explanation: String::new(),
        }
    }

    #[test]
    fn scores_only_measured_states() {
        let score = calculate_privacy_score(&[
            observation("dns", ShieldState::Protected),
            observation("webrtc", ShieldState::Attention),
            observation("sensor", ShieldState::Unknown),
            observation("mdm", ShieldState::NotApplicable),
        ]);

        assert_eq!(score.verified, 1);
        assert_eq!(score.measurable, 2);
        assert_eq!(score.attention, 1);
        assert_eq!(score.unknown, 1);
        assert_eq!(score.percent(), Some(50));
    }

    #[test]
    fn empty_score_has_no_percentage() {
        assert_eq!(calculate_privacy_score(&[]).percent(), None);
    }

    #[test]
    fn unknown_never_counts_as_protected() {
        let score = calculate_privacy_score(&[
            observation("a", ShieldState::Unknown),
            observation("b", ShieldState::Unavailable),
            observation("c", ShieldState::NotApplicable),
        ]);
        assert_eq!(score.verified, 0);
        assert_eq!(score.measurable, 0);
        assert_eq!(score.unknown, 1);
        assert_eq!(score.percent(), None);
    }
}
