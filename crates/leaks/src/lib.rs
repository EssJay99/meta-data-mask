use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakSeverity {
    Ok,
    Attention,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LeakFinding {
    pub id: String,
    pub title: String,
    pub severity: LeakSeverity,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LeakReport {
    pub findings: Vec<LeakFinding>,
    pub vpn_interface_suspected: bool,
}

/// Local-only leak observations that do not call external APIs.
#[must_use]
pub fn inspect_local_network() -> LeakReport {
    let mut findings = Vec::new();
    let mut vpn_interface_suspected = false;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        if let Ok(ifaces) = list_interface_names() {
            vpn_interface_suspected = ifaces.iter().any(|name| looks_like_vpn_iface(name));
            findings.push(LeakFinding {
                id: "vpn_iface".to_owned(),
                title: "VPN interface".to_owned(),
                severity: if vpn_interface_suspected {
                    LeakSeverity::Ok
                } else {
                    LeakSeverity::Attention
                },
                detail: if vpn_interface_suspected {
                    "A tunnel-style network interface is present (any VPN vendor).".to_owned()
                } else {
                    "No obvious tunnel interface detected. Use any VPN or our optional network."
                        .to_owned()
                },
            });

            let has_global_v6 = ifaces.iter().any(|name| name != "lo" && name != "lo0");
            findings.push(LeakFinding {
                id: "ipv6_presence".to_owned(),
                title: "IPv6 interfaces".to_owned(),
                severity: if has_global_v6 {
                    LeakSeverity::Attention
                } else {
                    LeakSeverity::Unknown
                },
                detail: if has_global_v6 {
                    "Active interfaces may expose IPv6. Confirm your VPN covers IPv6 or disable it."
                        .to_owned()
                } else {
                    "Could not confirm IPv6 exposure from local interface names alone.".to_owned()
                },
            });
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        findings.push(LeakFinding {
            id: "vpn_iface".to_owned(),
            title: "VPN interface".to_owned(),
            severity: LeakSeverity::Unknown,
            detail: "Local interface inspection is not yet implemented for this OS.".to_owned(),
        });
    }

    findings.push(LeakFinding {
        id: "public_ip".to_owned(),
        title: "Public IP check".to_owned(),
        severity: LeakSeverity::Unknown,
        detail: "Public IP verification waits for a Meta Data Mask controlled endpoint so we never send identity probes to third parties.".to_owned(),
    });

    LeakReport {
        findings,
        vpn_interface_suspected,
    }
}

fn looks_like_vpn_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.contains("wireguard")
        || lower.contains("nordlynx")
        || lower.contains("proton")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn list_interface_names() -> std::io::Result<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        use std::fs;

        let mut names = Vec::new();
        for entry in fs::read_dir("/sys/class/net")? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("ifconfig").arg("-l").output()?;
        if !output.status.success() {
            return Err(std::io::Error::other("ifconfig failed"));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text.split_whitespace().map(str::to_owned).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::looks_like_vpn_iface;

    #[test]
    fn detects_common_tunnel_names() {
        assert!(looks_like_vpn_iface("utun3"));
        assert!(looks_like_vpn_iface("wg0"));
        assert!(!looks_like_vpn_iface("en0"));
    }
}
