use serde::{Deserialize, Serialize};

use metadata_mask_blocklist::{hosts_contains_mask_block, HOSTS_BEGIN_MARKER};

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

/// Optional hints from the desktop shell about the local DNS filter.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFilterHint {
    pub running: bool,
    pub bind_addr: Option<String>,
}

/// Local-only leak observations that do not call external identity APIs.
#[must_use]
pub fn inspect_local_network() -> LeakReport {
    inspect_local_network_with_hint(None)
}

#[must_use]
pub fn inspect_local_network_with_hint(filter: Option<LocalFilterHint>) -> LeakReport {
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
                    "No obvious tunnel interface detected. Use any VPN or self-hosted WireGuard."
                        .to_owned()
                },
            });

            findings.push(LeakFinding {
                id: "ipv6_presence".to_owned(),
                title: "IPv6 interfaces".to_owned(),
                severity: LeakSeverity::Attention,
                detail:
                    "Active interfaces may expose IPv6. Confirm your VPN covers IPv6 or disable it."
                        .to_owned(),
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

    findings.push(inspect_dns_resolvers());
    findings.push(inspect_hosts_sinkhole());
    findings.push(inspect_local_filter(filter));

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

fn inspect_dns_resolvers() -> LeakFinding {
    match read_resolver_nameservers() {
        Ok(servers) if !servers.is_empty() => {
            let loopback = servers.iter().any(|s| s.starts_with("127."));
            LeakFinding {
                id: "dns".to_owned(),
                title: "DNS resolvers".to_owned(),
                severity: if loopback {
                    LeakSeverity::Ok
                } else {
                    LeakSeverity::Attention
                },
                detail: if loopback {
                    format!(
                        "Resolver list includes loopback ({}). Local filtering can intercept queries.",
                        servers.join(", ")
                    )
                } else {
                    format!(
                        "System resolvers: {}. Not pointed at Mask's local filter yet — enable Tracker DNS and follow guided DNS/hosts steps for system-wide blocking.",
                        servers.join(", ")
                    )
                },
            }
        }
        Ok(_) => LeakFinding {
            id: "dns".to_owned(),
            title: "DNS resolvers".to_owned(),
            severity: LeakSeverity::Unknown,
            detail: "No nameservers were discovered from local resolver configuration.".to_owned(),
        },
        Err(detail) => LeakFinding {
            id: "dns".to_owned(),
            title: "DNS resolvers".to_owned(),
            severity: LeakSeverity::Unknown,
            detail,
        },
    }
}

fn inspect_hosts_sinkhole() -> LeakFinding {
    match read_hosts_file() {
        Ok(contents) if hosts_contains_mask_block(&contents) => LeakFinding {
            id: "hosts_sinkhole".to_owned(),
            title: "Hosts sinkhole".to_owned(),
            severity: LeakSeverity::Ok,
            detail: format!(
                "Hosts file contains a Mask Tracker DNS block ({HOSTS_BEGIN_MARKER})."
            ),
        },
        Ok(_) => LeakFinding {
            id: "hosts_sinkhole".to_owned(),
            title: "Hosts sinkhole".to_owned(),
            severity: LeakSeverity::Attention,
            detail: "No Mask Tracker DNS hosts block detected. Local DNS filter still helps when apps query it; system-wide hosts apply remains guided/elevated."
                .to_owned(),
        },
        Err(detail) => LeakFinding {
            id: "hosts_sinkhole".to_owned(),
            title: "Hosts sinkhole".to_owned(),
            severity: LeakSeverity::Unknown,
            detail,
        },
    }
}

fn inspect_local_filter(filter: Option<LocalFilterHint>) -> LeakFinding {
    match filter {
        Some(hint) if hint.running => LeakFinding {
            id: "local_filter".to_owned(),
            title: "Local DNS filter".to_owned(),
            severity: LeakSeverity::Ok,
            detail: format!(
                "Mask local DNS filter is running{}.",
                hint.bind_addr
                    .as_ref()
                    .map(|addr| format!(" on {addr}"))
                    .unwrap_or_default()
            ),
        },
        Some(_) => LeakFinding {
            id: "local_filter".to_owned(),
            title: "Local DNS filter".to_owned(),
            severity: LeakSeverity::Attention,
            detail: "Tracker DNS is enabled in the UI but the local filter is not running."
                .to_owned(),
        },
        None => LeakFinding {
            id: "local_filter".to_owned(),
            title: "Local DNS filter".to_owned(),
            severity: LeakSeverity::Unknown,
            detail: "Local filter status was not supplied by the desktop shell.".to_owned(),
        },
    }
}

fn read_resolver_nameservers() -> Result<Vec<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("scutil")
            .arg("--dns")
            .output()
            .map_err(|error| format!("scutil --dns failed: {error}"))?;
        if !output.status.success() {
            return Err("scutil --dns exited with an error".to_owned());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut servers = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver[") {
                if let Some((_, value)) = rest.split_once("] : ") {
                    let server = value.trim().to_owned();
                    if !server.is_empty() && !servers.contains(&server) {
                        servers.push(server);
                    }
                }
            }
        }
        // Prefer the first resolver's servers (usually the active one).
        Ok(servers.into_iter().take(8).collect())
    }

    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/etc/resolv.conf")
            .map_err(|error| format!("could not read /etc/resolv.conf: {error}"))?;
        let mut servers = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(value) = trimmed.strip_prefix("nameserver ") {
                let server = value.trim().to_owned();
                if !server.is_empty() && !servers.contains(&server) {
                    servers.push(server);
                }
            }
        }
        Ok(servers)
    }

    #[cfg(target_os = "windows")]
    {
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses }) | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique",
            ])
            .output()
            .map_err(|error| format!("powershell DNS query failed: {error}"))?;
        if !output.status.success() {
            return Err("could not query Windows DNS client addresses".to_owned());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Err("resolver inspection is not implemented for this OS".to_owned())
    }
}

fn read_hosts_file() -> Result<String, String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        std::fs::read_to_string("/etc/hosts")
            .map_err(|error| format!("could not read /etc/hosts: {error}"))
    }

    #[cfg(target_os = "windows")]
    {
        let path = r"C:\Windows\System32\drivers\etc\hosts";
        std::fs::read_to_string(path).map_err(|error| format!("could not read hosts file: {error}"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Err("hosts inspection is not implemented for this OS".to_owned())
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
    use super::{hosts_contains_mask_block, looks_like_vpn_iface, LocalFilterHint};
    use metadata_mask_blocklist::{HOSTS_BEGIN_MARKER, HOSTS_END_MARKER};

    #[test]
    fn detects_common_tunnel_names() {
        assert!(looks_like_vpn_iface("utun3"));
        assert!(looks_like_vpn_iface("wg0"));
        assert!(!looks_like_vpn_iface("en0"));
    }

    #[test]
    fn recognizes_hosts_markers() {
        let sample = format!("{HOSTS_BEGIN_MARKER}\n0.0.0.0 ads.test\n{HOSTS_END_MARKER}\n");
        assert!(hosts_contains_mask_block(&sample));
        let _ = LocalFilterHint {
            running: true,
            bind_addr: Some("127.0.0.1:5353".to_owned()),
        };
    }
}
