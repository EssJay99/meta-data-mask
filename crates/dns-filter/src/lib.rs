//! Local UDP DNS sinkhole / forwarder for Tracker DNS.
//!
//! Default bind is `127.0.0.1:5353` (non-privileged). Port 53 requires elevation
//! and is attempted only when explicitly requested. Blocked names get `NXDOMAIN`
//! (no upstream query). Everything else is forwarded to a configured upstream.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use metadata_mask_blocklist::BlocklistEngine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Non-privileged loopback DNS port used when system port 53 is unavailable.
pub const DEFAULT_FILTER_ADDR: &str = "127.0.0.1:5353";
/// Privileged system DNS port (requires elevation to bind).
pub const SYSTEM_DNS_ADDR: &str = "127.0.0.1:53";
/// Default upstream for allowed queries (Quad9 — no logging claims; user-replaceable).
pub const DEFAULT_UPSTREAM: &str = "9.9.9.9:53";

#[derive(Debug, Error)]
pub enum DnsFilterError {
    #[error("failed to bind DNS filter on {addr}: {source}")]
    Bind {
        addr: String,
        #[source]
        source: io::Error,
    },
    #[error("invalid bind address: {0}")]
    InvalidBind(String),
    #[error("invalid upstream address: {0}")]
    InvalidUpstream(String),
    #[error("DNS filter is already running")]
    AlreadyRunning,
    #[error("DNS filter is not running")]
    NotRunning,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFilterConfig {
    pub bind_addr: String,
    pub upstream_addr: String,
    pub prefer_system_port: bool,
}

impl Default for DnsFilterConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_FILTER_ADDR.to_owned(),
            upstream_addr: DEFAULT_UPSTREAM.to_owned(),
            prefer_system_port: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFilterRuntimeStatus {
    pub running: bool,
    pub bind_addr: Option<String>,
    pub upstream_addr: Option<String>,
    pub queries_total: u64,
    pub blocked_total: u64,
    pub forwarded_total: u64,
    pub detail: String,
}

#[derive(Default)]
struct Counters {
    queries: AtomicU64,
    blocked: AtomicU64,
    forwarded: AtomicU64,
}

/// Background local DNS filter process.
pub struct DnsFilterHandle {
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    bind_addr: String,
    upstream_addr: String,
    join: Option<JoinHandle<()>>,
}

impl DnsFilterHandle {
    pub fn start(engine: BlocklistEngine, config: DnsFilterConfig) -> Result<Self, DnsFilterError> {
        let bind_candidates = if config.prefer_system_port {
            vec![SYSTEM_DNS_ADDR.to_owned(), config.bind_addr.clone()]
        } else {
            vec![config.bind_addr.clone()]
        };

        let mut last_err = None;
        let mut socket = None;
        let mut bound = String::new();
        for candidate in bind_candidates {
            let addr: SocketAddr = candidate
                .parse()
                .map_err(|_| DnsFilterError::InvalidBind(candidate.clone()))?;
            match UdpSocket::bind(addr) {
                Ok(sock) => {
                    sock.set_read_timeout(Some(Duration::from_millis(400)))
                        .map_err(|source| DnsFilterError::Bind {
                            addr: candidate.clone(),
                            source,
                        })?;
                    bound = candidate;
                    socket = Some(sock);
                    break;
                }
                Err(source) => {
                    last_err = Some((candidate, source));
                }
            }
        }

        let socket = match socket {
            Some(socket) => socket,
            None => {
                let (addr, source) = last_err.expect("at least one bind attempt");
                return Err(DnsFilterError::Bind { addr, source });
            }
        };

        let upstream: SocketAddr = config
            .upstream_addr
            .parse()
            .map_err(|_| DnsFilterError::InvalidUpstream(config.upstream_addr.clone()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let stop_thread = Arc::clone(&stop);
        let counters_thread = Arc::clone(&counters);
        let join = thread::Builder::new()
            .name("mdm-dns-filter".to_owned())
            .spawn(move || run_loop(socket, engine, upstream, stop_thread, counters_thread))
            .map_err(|source| DnsFilterError::Bind {
                addr: bound.clone(),
                source,
            })?;

        Ok(Self {
            stop,
            counters,
            bind_addr: bound,
            upstream_addr: config.upstream_addr,
            join: Some(join),
        })
    }

    #[must_use]
    pub fn status(&self) -> DnsFilterRuntimeStatus {
        DnsFilterRuntimeStatus {
            running: !self.stop.load(Ordering::SeqCst),
            bind_addr: Some(self.bind_addr.clone()),
            upstream_addr: Some(self.upstream_addr.clone()),
            queries_total: self.counters.queries.load(Ordering::Relaxed),
            blocked_total: self.counters.blocked.load(Ordering::Relaxed),
            forwarded_total: self.counters.forwarded.load(Ordering::Relaxed),
            detail: format!(
                "Local DNS filter listening on {}. Blocked names never leave this machine; other queries forward to {}.",
                self.bind_addr, self.upstream_addr
            ),
        }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for DnsFilterHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn run_loop(
    socket: UdpSocket,
    engine: BlocklistEngine,
    upstream: SocketAddr,
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
) {
    let mut buf = [0_u8; 2048];
    while !stop.load(Ordering::SeqCst) {
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
            Err(_) => continue,
        };
        counters.queries.fetch_add(1, Ordering::Relaxed);
        let packet = &buf[..len];
        let Some(qname) = extract_qname(packet) else {
            continue;
        };

        if engine.is_blocked(&qname) {
            counters.blocked.fetch_add(1, Ordering::Relaxed);
            if let Some(response) = build_nxdomain(packet) {
                let _ = socket.send_to(&response, peer);
            }
            continue;
        }

        match forward_query(packet, upstream) {
            Ok(response) => {
                counters.forwarded.fetch_add(1, Ordering::Relaxed);
                let _ = socket.send_to(&response, peer);
            }
            Err(_) => {
                if let Some(response) = build_servfail(packet) {
                    let _ = socket.send_to(&response, peer);
                }
            }
        }
    }
}

fn forward_query(packet: &[u8], upstream: SocketAddr) -> io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.send_to(packet, upstream)?;
    let mut buf = [0_u8; 4096];
    let (len, _) = sock.recv_from(&mut buf)?;
    Ok(buf[..len].to_vec())
}

/// Extract the first question name from a DNS message.
pub fn extract_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, _) = read_name(packet, 12)?;
    Some(name)
}

fn read_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut return_offset = offset;
    let mut hops = 0_u8;

    loop {
        if hops > 16 || offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if len == 0 {
            offset += 1;
            if !jumped {
                return_offset = offset;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let pointer = (((len as usize) & 0x3F) << 8) | packet[offset + 1] as usize;
            if !jumped {
                return_offset = offset + 2;
            }
            offset = pointer;
            jumped = true;
            hops += 1;
            continue;
        }
        let size = len as usize;
        offset += 1;
        if offset + size > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + size])
            .ok()?
            .to_ascii_lowercase();
        labels.push(label);
        offset += size;
        if !jumped {
            return_offset = offset;
        }
    }

    Some((labels.join("."), return_offset))
}

fn build_nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    build_response(query, 0x8003)
}

fn build_servfail(query: &[u8]) -> Option<Vec<u8>> {
    build_response(query, 0x8002)
}

fn build_response(query: &[u8], flags: u16) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut out = query.to_vec();
    out[2] = (flags >> 8) as u8;
    out[3] = (flags & 0xff) as u8;
    // ANCOUNT / NSCOUNT / ARCOUNT = 0
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    // Keep question section only.
    let (_, qend) = read_name(query, 12)?;
    let end = qend + 4; // QTYPE + QCLASS
    if end > out.len() {
        return None;
    }
    out.truncate(end);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{
        build_nxdomain, extract_qname, DnsFilterConfig, DnsFilterHandle, DEFAULT_FILTER_ADDR,
    };
    use metadata_mask_blocklist::default_lab_engine;
    use std::net::UdpSocket;
    use std::time::Duration;

    fn sample_query(name: &str) -> Vec<u8> {
        let mut packet = vec![
            0x12, 0x34, // id
            0x01, 0x00, // flags
            0x00, 0x01, // qdcount
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        packet
    }

    #[test]
    fn extracts_qname_from_query() {
        let packet = sample_query("www.google-analytics.com");
        assert_eq!(
            extract_qname(&packet).as_deref(),
            Some("www.google-analytics.com")
        );
    }

    #[test]
    fn nxdomain_preserves_id_and_question() {
        let packet = sample_query("ads.example.com");
        let response = build_nxdomain(&packet).expect("response");
        assert_eq!(&response[0..2], &packet[0..2]);
        assert_eq!(response[2], 0x80);
        assert_eq!(response[3], 0x03);
        assert_eq!(extract_qname(&response).as_deref(), Some("ads.example.com"));
    }

    #[test]
    fn filter_blocks_without_upstream_for_listed_domain() {
        let engine = default_lab_engine();
        // Bind an ephemeral port for the test to avoid clashing with DEFAULT.
        let probe = UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        let addr = probe.local_addr().expect("addr").to_string();
        drop(probe);

        let handle = DnsFilterHandle::start(
            engine,
            DnsFilterConfig {
                bind_addr: addr.clone(),
                upstream_addr: "9.9.9.9:53".to_owned(),
                prefer_system_port: false,
            },
        )
        .expect("start filter");

        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let query = sample_query("google-analytics.com");
        client.send_to(&query, &addr).expect("send");
        let mut buf = [0_u8; 512];
        let (len, _) = client.recv_from(&mut buf).expect("recv nxdomain");
        assert_eq!(buf[2], 0x80);
        assert_eq!(buf[3], 0x03);
        assert!(len >= 12);

        let status = handle.status();
        assert!(status.running);
        assert_eq!(status.blocked_total, 1);
        handle.stop();
        let _ = DEFAULT_FILTER_ADDR;
    }
}
