use serde::{Deserialize, Serialize};

/// Guided LAN Quiet status. Live OS service toggles require a privileged helper.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LanQuietOverall {
    Protected,
    Attention,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LanQuietStatus {
    pub platform: String,
    pub overall: LanQuietOverall,
    pub system_toggles_available: bool,
    pub detail: String,
}

#[must_use]
pub fn guided_status(platform: &str, completed_ratio: f32) -> LanQuietStatus {
    let overall = if completed_ratio <= 0.0 {
        LanQuietOverall::Unknown
    } else if completed_ratio >= 1.0 {
        LanQuietOverall::Protected
    } else {
        LanQuietOverall::Attention
    };

    LanQuietStatus {
        platform: platform.to_owned(),
        overall,
        system_toggles_available: false,
        detail: "LAN Quiet uses guided playbooks until a privileged helper can apply reversible OS discovery toggles.".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{guided_status, LanQuietOverall};

    #[test]
    fn ratios_map_to_honest_states() {
        assert_eq!(
            guided_status("macos", 0.0).overall,
            LanQuietOverall::Unknown
        );
        assert_eq!(
            guided_status("windows", 0.5).overall,
            LanQuietOverall::Attention
        );
        assert_eq!(
            guided_status("linux", 1.0).overall,
            LanQuietOverall::Protected
        );
        assert!(!guided_status("linux", 1.0).system_toggles_available);
    }
}
