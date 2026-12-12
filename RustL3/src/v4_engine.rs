use crate::v4_dns::{
    build_a_response, build_aaaa_response, build_nodata, build_nxdomain, extract_a_records,
    parse_dns_question, FakeIpPool,
};
use crate::anytls::pool::AnyTlsSessionPool;
use crate::anytls::proto::TargetAddr;
use crate::anytls::AnyTlsConfig;
use crate::outbound::{
    OutboundBackend, OutboundPool, OutboundResolveError, OutboundSlot, RuleFallbackPolicy,
};
use crate::v4_rules::{RuleAction, RuleEngine};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::LocalSet;

const MAX_ROUTING_LOGS: usize = 256;
const MAX_DIRECT_TCP_CONNS: usize = 1024;
const MAX_UDP_NAT_SESSIONS: usize = 1024;
const MAX_DNAT_ENTRIES: usize = 4096;
const MAX_DIRECT_DNS_CACHE: usize = 2048;
const MAX_PENDING_FAKE_PER_IP: usize = 16;
const MAX_PENDING_FAKE_TOTAL: usize = 1024;

struct PendingProxyDns {
    fake_ip: Ipv4Addr,
    dns_payload: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}
const INGEST_CHANNEL_CAP: usize = 512;
const INTERNAL_DNS_SPORT_BASE: u16 = 61000;

pub type TunTxCallback =
    Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, family: u8)>;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct DSVPNV4Stats {
    pub packets_from_system: u64,
    pub packets_to_system: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub last_rx_uptime_ms: u64,
    pub routing_log_version: u64,
    pub direct_route_version: u64,
    pub wg_handshake_failures: u64,
    pub udp_io_errors: u64,
    pub dns_direct_fallbacks: u64,
    pub dns_direct_timeouts: u64,
    pub dns_proxy_timeouts: u64,
    pub tcp_pool_drops: u64,
    pub udp_nat_drops: u64,
    pub socks5_errors: u64,
    pub dns_direct_queries: u64,
    pub dns_proxy_queries: u64,
    pub uptime_ms: u64,
    pub wg_decrypt_errors: u64,
}

#[derive(Deserialize, Clone)]
pub struct V4EngineConfig {
    pub private_key_b64: String,
    pub peer_public_key_b64: String,
    pub reserved: [u8; 3],
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub is_awg: bool,
    pub warp_ipv4: String,
    pub warp_ipv6: Option<String>,
    pub mtu: u16,
    pub is_global_mode: bool,
    pub final_action: u8,
    pub use_ipv6_fakeip: bool,
    pub block_external_dns: bool,
    pub allowed_dns_ipv4s: Vec<String>,
    pub direct_dns_servers: Vec<String>,
    pub idx_path: Option<String>,
    pub if_index: u32,
    pub socks5_host: Option<String>,
    pub socks5_port: u16,
    pub socks5_user: Option<String>,
    pub socks5_pass: Option<String>,
    #[serde(default)]
    pub primary_slot_kind: String,
    #[serde(default)]
    pub primary_anytls: Option<V4OutboundSlotConfig>,
    #[serde(default)]
    pub outbound_slots: Vec<V4OutboundSlotConfig>,
}

fn default_true() -> bool {
    true
}

fn default_keepalive_secs() -> u64 {
    30
}

#[derive(Deserialize, Clone, Debug)]
pub struct V4OutboundSlotConfig {
    pub slot: u8,
    pub id: String,
    pub label: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default = "default_keepalive_secs")]
    pub idle_check_secs: u64,
    #[serde(default = "default_keepalive_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub min_idle_session: u32,
}

fn make_anytls_config(slot_cfg: &V4OutboundSlotConfig) -> AnyTlsConfig {
    AnyTlsConfig {
        server: slot_cfg.server.clone(),
        port: slot_cfg.port,
        password: slot_cfg.password.clone(),
        sni: slot_cfg.sni.clone(),
        alpn: if slot_cfg.alpn.is_empty() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            slot_cfg.alpn.clone()
        },
        insecure: slot_cfg.insecure,
        udp: slot_cfg.udp,
        idle_session_check_interval_secs: slot_cfg.idle_check_secs.clamp(1, u16::MAX as u64) as u16,
        idle_session_timeout_secs: slot_cfg.idle_timeout_secs.clamp(1, u16::MAX as u64) as u16,
        min_idle_session: slot_cfg.min_idle_session.min(u16::MAX as u32) as u16,
    }
}

pub fn build_outbound_pool(cfg: &V4EngineConfig) -> OutboundPool {
    let mut pool = OutboundPool::new();
    if cfg.primary_slot_kind.eq_ignore_ascii_case("anytls") {
        if let Some(ref p_cfg) = cfg.primary_anytls {
            let _ = pool.set_slot(
                0,
                Some(OutboundSlot::anytls(
                    p_cfg.id.clone(),
                    p_cfg.label.clone(),
                    make_anytls_config(p_cfg),
                )),
            );
        }
    } else {
        let primary_label = if cfg.is_awg { "AWG" } else { "WG" }.to_string();
        let _ = pool.set_slot(
            0,
            Some(OutboundSlot::warp(
                "primary".to_string(),
                primary_label,
                cfg.is_awg,
                format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port),
                cfg.socks5_host.is_some(),
            )),
        );
    }
    for slot_cfg in &cfg.outbound_slots {
        if !(1..=4).contains(&slot_cfg.slot) {
            continue;
        }
        if slot_cfg.kind.eq_ignore_ascii_case("anytls") {
            let _ = pool.set_slot(
                slot_cfg.slot,
                Some(OutboundSlot::anytls(
                    slot_cfg.id.clone(),
                    slot_cfg.label.clone(),
                    make_anytls_config(slot_cfg),
                )),
            );
        }
    }
    pool.set_if_index(cfg.if_index);
    pool
}

#[derive(Serialize, Clone)]
pub struct RoutingLogEntry {
    pub timestamp: f64,
    pub host: String,
    pub action: String,
    pub match_type: String,
}

const MAX_ERROR_LOG_ENTRIES: usize = 32;
const ERROR_LOG_COOLDOWN_MS: u64 = 2_000;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ErrorLogEntry {
    pub timestamp: f64,
    pub category: String,
    pub detail: String,
}

fn push_error_log(
    logs: &Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    throttle: &Arc<Mutex<HashMap<String, u64>>>,
    start: Instant,
    category: &str,
    detail: String,
) {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if let Ok(mut map) = throttle.lock() {
        if let Some(&last_ms) = map.get(category) {
            if elapsed_ms.saturating_sub(last_ms) < ERROR_LOG_COOLDOWN_MS {
                return;
            }
        }
        if map.len() >= 16 {
            map.clear();
        }
        map.insert(category.to_string(), elapsed_ms);
    }
    let clean_detail: String = detail.chars().take(160).collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_ERROR_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(ErrorLogEntry {
            timestamp: ts,
            category: category.to_string(),
            detail: clean_detail,
        });
    }
}

struct AtomicStats {
    packets_from_system: AtomicU64,
    packets_to_system: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    last_rx_uptime_ms: AtomicU64,
    routing_log_version: AtomicU64,
    direct_route_version: AtomicU64,
    wg_handshake_failures: AtomicU64,
    udp_io_errors: AtomicU64,
    dns_direct_fallbacks: AtomicU64,
    dns_direct_timeouts: AtomicU64,
    dns_proxy_timeouts: AtomicU64,
    tcp_pool_drops: AtomicU64,
    udp_nat_drops: AtomicU64,
    socks5_errors: AtomicU64,
    dns_direct_queries: AtomicU64,
    dns_proxy_queries: AtomicU64,
    wg_decrypt_errors: AtomicU64,
}

impl AtomicStats {
    fn new() -> Self {
        Self {
            packets_from_system: AtomicU64::new(0),
            packets_to_system: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            last_rx_uptime_ms: AtomicU64::new(0),
            routing_log_version: AtomicU64::new(0),
            direct_route_version: AtomicU64::new(0),
            wg_handshake_failures: AtomicU64::new(0),
            udp_io_errors: AtomicU64::new(0),
            dns_direct_fallbacks: AtomicU64::new(0),
            dns_direct_timeouts: AtomicU64::new(0),
            dns_proxy_timeouts: AtomicU64::new(0),
            tcp_pool_drops: AtomicU64::new(0),
            udp_nat_drops: AtomicU64::new(0),
            socks5_errors: AtomicU64::new(0),
            dns_direct_queries: AtomicU64::new(0),
            dns_proxy_queries: AtomicU64::new(0),
            wg_decrypt_errors: AtomicU64::new(0),
        }
    }
}

enum EngineCmd {
    ReloadRules {
        idx_path: Option<String>,
        is_global: bool,
        final_action: RuleAction,
    },
    SwitchEndpoint {
        cfg: V4EngineConfig,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
    ReconnectUdp { if_index: u32 },
    SetSleep(bool),
    TrimMemory,
    Shutdown,
}

pub struct DSVPNV4Engine {
    ingest_tx: mpsc::Sender<Vec<u8>>,
    cmd_tx: mpsc::UnboundedSender<EngineCmd>,
    stats: Arc<AtomicStats>,
    logs: Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    error_logs: Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    direct_ips: Arc<Mutex<HashSet<u32>>>,
    outbound_pool: Arc<Mutex<OutboundPool>>,
    alive: Arc<AtomicBool>,
    start_instant: Instant,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

struct TxSender {
    cb: TunTxCallback,
    ctx: usize,
    stats: Arc<AtomicStats>,
}

impl TxSender {
    #[inline]
    fn send_to_tun(&self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        let ver = pkt[0] >> 4;
        let family: u8 = if ver == 6 { 6 } else { 4 };
        if let Some(cb) = self.cb {
            self.stats.packets_to_system.fetch_add(1, Ordering::Relaxed);
            self.stats
                .rx_bytes
                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
            unsafe {
                cb(self.ctx as *mut c_void, pkt.as_ptr(), pkt.len(), family);
            }
        }
    }
}

fn decode_b64_32(s: &str) -> Option<[u8; 32]> {
    let bytes = base64_decode(s.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn bind_socket_if(sock: &Socket, is_v6: bool, if_index: u32) {
    if if_index == 0 {
        return;
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    unsafe {
        use std::os::unix::io::AsRawFd;
        let fd = sock.as_raw_fd();
        let idx = if_index as libc::c_uint;
        if is_v6 {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                &idx as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        } else {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &idx as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    let _ = (sock, is_v6);
}

async fn connect_direct_udp(target: SocketAddr, if_index: u32) -> std::io::Result<UdpSocket> {
    let is_v6 = target.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    bind_socket_if(&sock, is_v6, if_index);
    let bind_addr: SocketAddr = if is_v6 {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let tokio_udp = UdpSocket::from_std(std_udp)?;
    tokio_udp.connect(target).await?;
    Ok(tokio_udp)
}

fn is_interface_send_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOBUFS)
            | Some(libc::ENETUNREACH)
            | Some(libc::ENETDOWN)
            | Some(libc::EHOSTUNREACH)
            | Some(libc::EADDRNOTAVAIL)
    )
}

async fn connect_direct_tcp(target: SocketAddr, if_index: u32) -> std::io::Result<TcpStream> {
    let is_v6 = target.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    bind_socket_if(&sock, is_v6, if_index);
    match sock.connect(&target.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    let std_tcp: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_tcp)?;
    stream.writable().await?;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

#[derive(Clone, Debug)]
struct Socks5Config {
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
}

impl Socks5Config {
    fn from_cfg(cfg: &V4EngineConfig) -> Option<Self> {
        let host = cfg.socks5_host.as_deref()?.trim();
        if host.is_empty() || cfg.socks5_port == 0 {
            return None;
        }
        Some(Self {
            host: host.to_string(),
            port: cfg.socks5_port,
            user: cfg.socks5_user.clone().filter(|u| !u.is_empty()),
            pass: cfg.socks5_pass.clone().filter(|p| !p.is_empty()),
        })
    }
}

enum Socks5Target {
    Addr(SocketAddr),
    Domain(String, u16),
}

async fn connect_via_socks5(
    proxy: &Socks5Config,
    target: Socks5Target,
    if_index: u32,
) -> std::io::Result<TcpStream> {
    let mut addrs = tokio::net::lookup_host((proxy.host.as_str(), proxy.port)).await?;
    let proxy_addr = addrs.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "socks5 proxy resolve failed")
    })?;

    let mut stream = tokio::time::timeout(
        Duration::from_secs(8),
        connect_direct_tcp(proxy_addr, if_index),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks5 connect timeout"))??;

    let has_auth = proxy.user.is_some() && proxy.pass.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid socks5 version",
        ));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.user.as_deref().unwrap_or("");
            let pass = proxy.pass.as_deref().unwrap_or("");
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socks5 credentials too long",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            stream.write_all(&auth_req).await?;
            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "socks5 auth rejected",
                ));
            }
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socks5 auth method unsupported",
            ));
        }
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        Socks5Target::Addr(SocketAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        Socks5Target::Addr(SocketAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
        Socks5Target::Domain(dom, port) => {
            let db = dom.as_bytes();
            if db.is_empty() || db.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socks5 domain invalid",
                ));
            }
            req.push(0x03);
            req.push(db.len() as u8);
            req.extend_from_slice(db);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "socks5 connect failed",
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut bnd = [0u8; 6];
            stream.read_exact(&mut bnd).await?;
        }
        0x04 => {
            let mut bnd = [0u8; 18];
            stream.read_exact(&mut bnd).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut bnd = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut bnd).await?;
        }
        _ => {}
    }
    Ok(stream)
}

fn build_tunn(cfg: &V4EngineConfig) -> Option<Box<Tunn>> {
    let priv_b = decode_b64_32(&cfg.private_key_b64)?;
    let pub_b = decode_b64_32(&cfg.peer_public_key_b64)?;
    let static_priv = StaticSecret::from(priv_b);
    let peer_pub = PublicKey::from(pub_b);
    let index = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1))
        & 0x00FF_FFFF
        | 1;
    Tunn::new(static_priv, peer_pub, None, Some(25), index, None)
        .ok()
        .map(Box::new)
}

#[inline]
fn stamp_reserved(buf: &mut [u8], reserved: [u8; 3]) {
    if (reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0) && buf.len() >= 4 {
        buf[1] = reserved[0];
        buf[2] = reserved[1];
        buf[3] = reserved[2];
    }
}

/// Rewrites IPv4 source or destination address in place and updates IP + TCP/UDP checksums (RFC 1624).
fn rewrite_ipv4_addr(pkt: &mut [u8], new_src: Option<Ipv4Addr>, new_dst: Option<Ipv4Addr>) -> bool {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return false;
    }
    let old_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let old_dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if let Some(s) = new_src {
        pkt[12..16].copy_from_slice(&s.octets());
    }
    if let Some(d) = new_dst {
        pkt[16..20].copy_from_slice(&d.octets());
    }
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_csum = ipv4_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let proto = pkt[9];
    let cur_src = new_src.unwrap_or(old_src);
    let cur_dst = new_dst.unwrap_or(old_dst);
    if proto == 6 && pkt.len() >= ihl + 20 {
        pkt[ihl + 16] = 0;
        pkt[ihl + 17] = 0;
        let c = tcp_v4_checksum(cur_src, cur_dst, &pkt[ihl..]);
        pkt[ihl + 16..ihl + 18].copy_from_slice(&c.to_be_bytes());
    } else if proto == 17 && pkt.len() >= ihl + 8 {
        pkt[ihl + 6] = 0;
        pkt[ihl + 7] = 0;
        let c = udp_v4_checksum(cur_src, cur_dst, &pkt[ihl..]);
        pkt[ihl + 6..ihl + 8].copy_from_slice(&c.to_be_bytes());
    }
    true
}

#[inline]
fn extract_v4_ports(pkt: &[u8]) -> Option<(u16, u16)> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let proto = pkt[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 4 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some((sport, dport))
}

fn wrap_ipv4_udp(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let udp_csum = udp_v4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

#[inline]
fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

#[inline]
fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn ipv4_checksum(hdr: &[u8]) -> u16 {
    fold_checksum(sum_words(hdr))
}

#[inline]
fn tcp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_seg: &[u8]) -> u16 {
    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += 6u32 + (tcp_seg.len() as u32);
    sum += sum_words(tcp_seg);
    fold_checksum(sum)
}

#[inline]
fn udp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += 17u32 + (udp_seg.len() as u32);
    sum += sum_words(udp_seg);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

#[inline]
fn udp_v6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += 17u32 + (udp_seg.len() as u32);
    sum += sum_words(udp_seg);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

fn wrap_ipv6_udp(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 40 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let udp_csum = udp_v6_checksum(src_ip, dst_ip, &pkt[40..]);
    pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn record_routing_log(
    logs: &Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    stats: &Arc<AtomicStats>,
    host: &str,
    action: &str,
    match_type: &str,
) {
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_ROUTING_LOGS {
            guard.pop_front();
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        guard.push_back(RoutingLogEntry {
            timestamp: ts,
            host: host.to_string(),
            action: action.to_string(),
            match_type: match_type.to_string(),
        });
        stats.routing_log_version.fetch_add(1, Ordering::Relaxed);
    }
}

struct UdpNatEntry {
    sock: Arc<UdpSocket>,
    last_used: Instant,
}

async fn run_engine_loop(
    mut cfg: V4EngineConfig,
    mut ingest_rx: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCmd>,
    tx: Arc<TxSender>,
    stats: Arc<AtomicStats>,
    logs: Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    error_logs: Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    direct_ips: Arc<Mutex<HashSet<u32>>>,
    outbound_pool: Arc<Mutex<OutboundPool>>,
    alive: Arc<AtomicBool>,
) {
    let start_instant = Instant::now();
    let error_throttle: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::with_capacity(16)));
    let if_idx_atomic = Arc::new(AtomicU64::new(cfg.if_index as u64));
    let mut if_index = cfg.if_index;
    let mut is_sleeping = false;
    let mut udp_send_err_streak: u32 = 0;
    let mut last_auto_rebind = Instant::now() - Duration::from_secs(10);
    let active_direct_conns = Arc::new(AtomicU64::new(0));
    let mut warp_local_v4: Ipv4Addr = cfg.warp_ipv4.parse().unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    let initial_final = RuleAction::from_u8(cfg.final_action).unwrap_or(RuleAction::Proxy);
    let mut rules = if cfg.is_global_mode {
        RuleEngine::global(RuleAction::Proxy)
    } else if let Some(ref p) = cfg.idx_path {
        RuleEngine::from_idx_file(p, false).unwrap_or_else(|_| RuleEngine::global(initial_final))
    } else {
        RuleEngine::global(initial_final)
    };

    let mut fake_pool = FakeIpPool::new();
    let mut dnat_v4: HashMap<u32, Ipv4Addr> = HashMap::with_capacity(256);
    let mut dnat_port_v4: HashMap<(u32, u16, u16), Ipv4Addr> = HashMap::with_capacity(512);
    let mut dnat_order: VecDeque<u32> = VecDeque::with_capacity(256);
    let mut fake_to_real_v4: HashMap<u32, Ipv4Addr> = HashMap::with_capacity(256);
    let mut pending_proxy_dns: HashMap<u16, PendingProxyDns> = HashMap::with_capacity(64);
    let mut pending_fake_pkts: HashMap<u32, VecDeque<Vec<u8>>> = HashMap::with_capacity(64);
    let direct_dns_cache: Arc<Mutex<HashMap<(String, u16), (Vec<u8>, Instant)>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(256)));
    let mut pending_fake_pkt_total: usize = 0;
    let mut next_dns_sport: u16 = 0;

    let mut is_primary_anytls =
        cfg.primary_slot_kind.eq_ignore_ascii_case("anytls") && cfg.primary_anytls.is_some();
    let mut tunn = if is_primary_anytls {
        None
    } else {
        build_tunn(&cfg)
    };
    let endpoint_addr: Option<SocketAddr> = if is_primary_anytls {
        None
    } else {
        format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port)
            .parse()
            .ok()
    };
    let mut warp_udp: Option<Arc<UdpSocket>> = match endpoint_addr {
        Some(addr) => connect_direct_udp(addr, if_index).await.ok().map(Arc::new),
        None => None,
    };

    if let (Some(ref mut t), Some(ref u)) = (&mut tunn, &warp_udp) {
        let mut hs_buf = [0u8; 256];
        if let TunnResult::WriteToNetwork(pkt) = t.format_handshake_initiation(&mut hs_buf, false) {
            stamp_reserved(pkt, cfg.reserved);
            let _ = u.send(pkt).await;
            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
            stats.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        }
    }

    let lwip_parts = lwip::NetStack::new().ok();
    let (lwip_tx, mut lwip_stream_opt, mut lwip_listener_opt) = match lwip_parts {
        Some((stack, tcp_listener, _udp)) => {
            let (mut sink, stream) = stack.split();
            let (tx_ch, mut rx_ch) = mpsc::channel::<Vec<u8>>(512);
            tokio::task::spawn_local(async move {
                while let Some(pkt) = rx_ch.recv().await {
                    if sink.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
            (Some(tx_ch), Some(stream), Some(tcp_listener))
        }
        None => (None, None, None),
    };

    if let Some(mut lwip_stream) = lwip_stream_opt.take() {
        let tx_clone = Arc::clone(&tx);
        tokio::task::spawn_local(async move {
            while let Some(res) = lwip_stream.next().await {
                if let Ok(pkt) = res {
                    tx_clone.send_to_tun(&pkt);
                }
            }
        });
    }

    let fake_real_shared = Arc::new(Mutex::new(HashMap::<u32, Ipv4Addr>::new()));
    let fake_domain_shared = Arc::new(Mutex::new(HashMap::<u32, String>::new()));
    let fake_domain_v6_shared = Arc::new(Mutex::new(HashMap::<[u8; 16], String>::new()));
    let socks5_shared = Arc::new(Mutex::new(Socks5Config::from_cfg(&cfg)));
    let socks5_flow_set = Arc::new(Mutex::new(HashSet::<(u16, SocketAddr)>::new()));
    let anytls_flow_map = Arc::new(Mutex::new(HashMap::<(u16, SocketAddr), u8>::new()));
    if let Some(mut listener) = lwip_listener_opt.take() {
        let conns_counter = Arc::clone(&active_direct_conns);
        let if_idx_tcp = Arc::clone(&if_idx_atomic);
        let fake_real_map = Arc::clone(&fake_real_shared);
        let fake_domain_map = Arc::clone(&fake_domain_shared);
        let fake_domain_v6_map = Arc::clone(&fake_domain_v6_shared);
        let socks5_cfg_ref = Arc::clone(&socks5_shared);
        let socks5_flows_ref = Arc::clone(&socks5_flow_set);
        let anytls_flows_ref = Arc::clone(&anytls_flow_map);
        let outbound_pool_ref = Arc::clone(&outbound_pool);
        let tcp_stats = Arc::clone(&stats);
        let tcp_err_logs = Arc::clone(&error_logs);
        let tcp_err_throttle = Arc::clone(&error_throttle);
        tokio::task::spawn_local(async move {
            while let Some((mut client_stream, local_addr, remote_addr)) = listener.next().await {
                if conns_counter.load(Ordering::Relaxed) >= MAX_DIRECT_TCP_CONNS as u64 {
                    tcp_stats.tcp_pool_drops.fetch_add(1, Ordering::Relaxed);
                    drop(client_stream);
                    continue;
                }
                let anytls_slot_opt = anytls_flows_ref
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&(local_addr.port(), remote_addr)));
                let anytls_pool_opt: Option<Arc<AnyTlsSessionPool>> = anytls_slot_opt.and_then(|slot_id| {
                    outbound_pool_ref.lock().ok().and_then(|pool| {
                        pool.get(slot_id).and_then(|s| match &s.backend {
                            OutboundBackend::AnyTls { pool } => Some(Arc::clone(pool)),
                            _ => None,
                        })
                    })
                });

                let use_socks5 = anytls_pool_opt.is_none()
                    && socks5_flows_ref
                        .lock()
                        .map(|mut s| s.remove(&(local_addr.port(), remote_addr)))
                        .unwrap_or(false);
                let socks5_opt = if use_socks5 {
                    socks5_cfg_ref.lock().ok().and_then(|g| g.clone())
                } else {
                    None
                };

                let mut target = remote_addr;
                let mut fake_domain: Option<(String, u16)> = None;
                if let SocketAddr::V4(v4) = target {
                    if FakeIpPool::is_fake_v4(*v4.ip()) {
                        let key = u32::from(*v4.ip());
                        if let Ok(dg) = fake_domain_map.lock() {
                            if let Some(dom) = dg.get(&key) {
                                fake_domain = Some((dom.clone(), v4.port()));
                            }
                        }
                        if let Ok(g) = fake_real_map.lock() {
                            if let Some(&real_ip) = g.get(&key) {
                                target = SocketAddr::V4(std::net::SocketAddrV4::new(real_ip, v4.port()));
                            }
                        }
                    }
                } else if let SocketAddr::V6(v6) = target {
                    if FakeIpPool::is_fake_v6(*v6.ip()) {
                        if let Ok(dg6) = fake_domain_v6_map.lock() {
                            if let Some(dom) = dg6.get(&v6.ip().octets()) {
                                fake_domain = Some((dom.clone(), v6.port()));
                            }
                        }
                    }
                }
                let cur_if = if_idx_tcp.load(Ordering::Relaxed) as u32;
                let counter = Arc::clone(&conns_counter);
                let conn_stats = Arc::clone(&tcp_stats);
                let conn_err_logs = Arc::clone(&tcp_err_logs);
                let conn_err_throttle = Arc::clone(&tcp_err_throttle);
                let is_s5 = socks5_opt.is_some();
                counter.fetch_add(1, Ordering::Relaxed);
                tokio::task::spawn_local(async move {
                    if let Some(anytls_pool) = anytls_pool_opt {
                        let anytls_target = if let Some((dom, port)) = fake_domain {
                            TargetAddr::Domain(dom, port)
                        } else {
                            match target {
                                SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
                                SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
                            }
                        };
                        match anytls_pool.acquire_session().await {
                            Ok(handle) => {
                                if let Err(e) = handle.relay_bidirectional(client_stream, &anytls_target).await {
                                    conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "anytls", format!("{} -> {}", target, e));
                                }
                            }
                            Err(e) => {
                                conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "anytls", format!("{} -> {}", target, e));
                            }
                        }
                    } else {
                        let conn_res = if let Some(proxy_cfg) = socks5_opt {
                            let s5_target = if let Some((dom, port)) = fake_domain {
                                Socks5Target::Domain(dom, port)
                            } else {
                                Socks5Target::Addr(target)
                            };
                            connect_via_socks5(&proxy_cfg, s5_target, cur_if).await
                        } else {
                            connect_direct_tcp(target, cur_if).await
                        };
                        match conn_res {
                            Ok(mut server_stream) => {
                                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut server_stream).await;
                            }
                            Err(ref e) if is_s5 => {
                                conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "socks5", format!("{} -> {}", target, e));
                            }
                            Err(_) => {}
                        }
                    }
                    counter.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
    }

    let mut udp_nat: HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry> = HashMap::new();
    let mut wg_rx_buf = vec![0u8; 4096];
    let mut wg_dec_buf = vec![0u8; 4096];
    let mut wg_enc_buf = vec![0u8; 4096];
    let mut wg_tick = tokio::time::interval(Duration::from_millis(250));
    let mut dns_retry_tick = tokio::time::interval(Duration::from_millis(600));
    let mut nat_gc_tick = tokio::time::interval(Duration::from_secs(15));

    while alive.load(Ordering::Relaxed) {
        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    EngineCmd::Shutdown => {
                        alive.store(false, Ordering::Relaxed);
                        break;
                    }
                    EngineCmd::SetSleep(s) => {
                        is_sleeping = s;
                    }
                    EngineCmd::TrimMemory => {
                        fake_pool.clear();
                        dnat_v4.clear();
                        dnat_order.clear();
                        fake_to_real_v4.clear();
                        dnat_port_v4.clear();
                        pending_proxy_dns.clear();
                        pending_fake_pkts.clear();
                        pending_fake_pkt_total = 0;
                        udp_nat.clear();
                        if let Ok(mut g) = fake_domain_shared.lock() {
                            g.clear();
                        }
                        if let Ok(mut g) = fake_domain_v6_shared.lock() {
                            g.clear();
                        }
                        if let Ok(mut g) = socks5_flow_set.lock() {
                            g.clear();
                        }
                        if let Ok(mut g) = anytls_flow_map.lock() {
                            g.clear();
                        }
                        if let Ok(mut g) = direct_dns_cache.lock() {
                            g.clear();
                        }
                    }
                    EngineCmd::ReconnectUdp { if_index: new_if } => {
                        let prev_if = if_index;
                        if_index = new_if;
                        if_idx_atomic.store(new_if as u64, Ordering::Relaxed);
                        if let Ok(pool) = outbound_pool.lock() {
                            pool.set_if_index(new_if);
                            if new_if != prev_if {
                                pool.invalidate_all_anytls(false);
                            }
                        }
                        if new_if != prev_if {
                            udp_nat.clear();
                        }
                        udp_send_err_streak = 0;
                        if !is_primary_anytls {
                        if let Some(addr) = format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port).parse().ok() {
                            let reconnected = match connect_direct_udp(addr, if_index).await {
                                Ok(u) => Ok(u),
                                Err(_) if if_index > 0 => {
                                    if_index = 0;
                                    if_idx_atomic.store(0, Ordering::Relaxed);
                                    connect_direct_udp(addr, 0).await
                                }
                                Err(e) => Err(e),
                            };
                            if let Ok(u) = reconnected {
                                warp_udp = Some(Arc::new(u));
                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                    let mut hs = [0u8; 256];
                                    if let TunnResult::WriteToNetwork(pkt) = t.format_handshake_initiation(&mut hs, false) {
                                        stamp_reserved(pkt, cfg.reserved);
                                        let _ = sock.send(pkt).await;
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        }
                    }
                    EngineCmd::SwitchEndpoint { cfg: new_cfg, ack } => {
                        cfg = new_cfg;
                        is_primary_anytls = cfg.primary_slot_kind.eq_ignore_ascii_case("anytls")
                            && cfg.primary_anytls.is_some();
                        if let Ok(ip) = cfg.warp_ipv4.parse::<Ipv4Addr>() {
                            warp_local_v4 = ip;
                        }
                        pending_proxy_dns.clear();
                        if let Ok(mut g) = socks5_shared.lock() {
                            *g = Socks5Config::from_cfg(&cfg);
                        }
                        if let Ok(mut pool) = outbound_pool.lock() {
                            *pool = build_outbound_pool(&cfg);
                        }
                        if cfg.if_index > 0 {
                            if_index = cfg.if_index;
                            if_idx_atomic.store(cfg.if_index as u64, Ordering::Relaxed);
                        }
                        let mut rc = -1;
                        if is_primary_anytls {
                            tunn = None;
                            warp_udp = None;
                            rc = 0;
                        } else {
                            tunn = build_tunn(&cfg);
                            if let Some(addr) = format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port).parse().ok() {
                                warp_udp = connect_direct_udp(addr, if_index).await.ok().map(Arc::new);
                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                    let mut hs = [0u8; 256];
                                    if let TunnResult::WriteToNetwork(pkt) = t.format_handshake_initiation(&mut hs, false) {
                                        stamp_reserved(pkt, cfg.reserved);
                                        if sock.send(pkt).await.is_ok() {
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            rc = 0;
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(tx_ack) = ack {
                            let _ = tx_ack.send(rc);
                        }
                    }
                    EngineCmd::ReloadRules { idx_path, is_global, final_action } => {
                        cfg.is_global_mode = is_global;
                        rules = if is_global {
                            RuleEngine::global(RuleAction::Proxy)
                        } else if let Some(ref p) = idx_path {
                            RuleEngine::from_idx_file(p, false).unwrap_or_else(|_| RuleEngine::global(final_action))
                        } else {
                            RuleEngine::global(final_action)
                        };
                    }
                }
            }

            Some(mut pkt) = ingest_rx.recv() => {
                if pkt.len() < 20 {
                    continue;
                }
                let ver = pkt[0] >> 4;
                if ver == 4 {
                    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                    if ihl < 20 || pkt.len() < ihl {
                        continue;
                    }
                    let proto = pkt[9];
                    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

                    if proto == 17 && pkt.len() >= ihl + 8 {
                        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        if dst_port == 53 && (!cfg.is_global_mode || is_primary_anytls) {
                            let dns_payload = &pkt[ihl + 8..];
                            if let Some(q) = parse_dns_question(dns_payload) {
                                let (action, dns_slot, mtype) = if cfg.is_global_mode {
                                    (RuleAction::Proxy, 0u8, "global")
                                } else {
                                    let d = rules.match_domain_decision(&q.qname);
                                    (d.action, d.outbound_slot, d.match_kind)
                                };
                                record_routing_log(&logs, &stats, &q.qname, action.label(), mtype);
                                match action {
                                    RuleAction::Reject => {
                                        let resp = build_nxdomain(dns_payload, q.question_end);
                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Proxy => {
                                        let resp = if q.qtype == 1 {
                                            let fip = fake_pool.alloc_v4(&q.qname);
                                            if let Ok(mut dg) = fake_domain_shared.lock() {
                                                if dg.len() > MAX_DNAT_ENTRIES {
                                                    dg.clear();
                                                }
                                                dg.insert(u32::from(fip), q.qname.clone());
                                            }
                                            let anytls_dns_pool = outbound_pool.lock().ok().and_then(|pool| {
                                                pool.get(dns_slot)
                                                    .or_else(|| pool.get(0))
                                                    .and_then(|s| match &s.backend {
                                                        OutboundBackend::AnyTls { pool } => Some(Arc::clone(pool)),
                                                        _ => None,
                                                    })
                                            });
                                            if let Some(anytls_pool) = anytls_dns_pool {
                                                let already_resolved = fake_real_shared
                                                    .lock()
                                                    .map(|g| g.contains_key(&u32::from(fip)))
                                                    .unwrap_or(false);
                                                if !already_resolved {
                                                    stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                                    let dns_query = dns_payload.to_vec();
                                                    let fake_real_c = Arc::clone(&fake_real_shared);
                                                    let stats_c = Arc::clone(&stats);
                                                    let err_logs_c = Arc::clone(&error_logs);
                                                    let err_throttle_c = Arc::clone(&error_throttle);
                                                    let fkey = u32::from(fip);
                                                    tokio::task::spawn_local(async move {
                                                        let dns_srv = SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53));
                                                        match anytls_pool.acquire_session().await {
                                                            Ok(handle) => match handle.exchange_tcp_dns(dns_srv, &dns_query).await {
                                                                Ok(resp) => {
                                                                    let addrs = extract_a_records(&resp);
                                                                    if let Some(&real_ip) = addrs.first() {
                                                                        if let Ok(mut g) = fake_real_c.lock() {
                                                                            g.insert(fkey, real_ip);
                                                                        }
                                                                    }
                                                                }
                                                                Err(e) => {
                                                                    stats_c.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                                                    push_error_log(&err_logs_c, &err_throttle_c, start_instant, "dns_proxy", format!("anytls dns: {e}"));
                                                                }
                                                            },
                                                            Err(e) => {
                                                                stats_c.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                                                push_error_log(&err_logs_c, &err_throttle_c, start_instant, "dns_proxy", format!("anytls dns dial: {e}"));
                                                            }
                                                        }
                                                    });
                                                }
                                            } else if !fake_to_real_v4.contains_key(&u32::from(fip))
                                                && !pending_proxy_dns.values().any(|p| p.fake_ip == fip)
                                            {
                                                stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                                // Pre-resolve real IP over WARP 1.1.1.1:53 in background
                                                let sport = INTERNAL_DNS_SPORT_BASE.wrapping_add(next_dns_sport % 1000);
                                                next_dns_sport = next_dns_sport.wrapping_add(1);
                                                pending_proxy_dns.insert(
                                                    sport,
                                                    PendingProxyDns {
                                                        fake_ip: fip,
                                                        dns_payload: dns_payload.to_vec(),
                                                        sent_at: Instant::now(),
                                                        retries: 0,
                                                    },
                                                );
                                                let qpkt = wrap_ipv4_udp(warp_local_v4, Ipv4Addr::new(1, 1, 1, 1), sport, 53, dns_payload);
                                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                                    if let TunnResult::WriteToNetwork(enc) = t.encapsulate(&qpkt, &mut wg_enc_buf) {
                                                        stamp_reserved(enc, cfg.reserved);
                                                        let _ = sock.send(enc).await;
                                                    }
                                                }
                                            }
                                            build_a_response(dns_payload, q.question_end, fip, 30)
                                        } else if q.qtype == 28 && cfg.use_ipv6_fakeip {
                                            let fip6 = fake_pool.alloc_v6(&q.qname);
                                            if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                if dg6.len() > MAX_DNAT_ENTRIES {
                                                    dg6.clear();
                                                }
                                                dg6.insert(fip6.octets(), q.qname.clone());
                                            }
                                            build_aaaa_response(dns_payload, q.question_end, fip6, 30)
                                        } else {
                                            build_nodata(dns_payload, q.question_end)
                                        };
                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Direct => {
                                        stats.dns_direct_queries.fetch_add(1, Ordering::Relaxed);
                                        let cache_key = (q.qname.clone(), q.qtype);
                                        if let Ok(dc) = direct_dns_cache.lock() {
                                            if let Some((cached, ts)) = dc.get(&cache_key) {
                                                if ts.elapsed() < Duration::from_secs(60) && cached.len() >= 2 && dns_payload.len() >= 2 {
                                                    let mut resp = cached.clone();
                                                    resp[0] = dns_payload[0];
                                                    resp[1] = dns_payload[1];
                                                    let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                                    tx.send_to_tun(&reply);
                                                    continue;
                                                }
                                            }
                                        }
                                        let upstream = cfg
                                            .direct_dns_servers
                                            .first()
                                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5));
                                        let secondary = cfg
                                            .direct_dns_servers
                                            .get(1)
                                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                            .unwrap_or(Ipv4Addr::new(119, 29, 29, 29));
                                        let query_owned = dns_payload.to_vec();
                                        let tx_dns = Arc::clone(&tx);
                                        let direct_ips_c = Arc::clone(&direct_ips);
                                        let stats_c = Arc::clone(&stats);
                                        let err_logs_c = Arc::clone(&error_logs);
                                        let err_throttle_c = Arc::clone(&error_throttle);
                                        let dns_cache_c = Arc::clone(&direct_dns_cache);
                                        let cur_if = if_index;
                                        tokio::task::spawn_local(async move {
                                            let mut rbuf1 = [0u8; 1500];
                                            let mut rbuf2 = [0u8; 1500];
                                            let mut resolved_buf: Option<Vec<u8>> = None;
                                            let sock1 = match connect_direct_udp(SocketAddr::from((upstream, 53)), cur_if).await {
                                                Ok(s) if s.send(&query_owned).await.is_ok() => Some(s),
                                                _ => None,
                                            };
                                            if let Some(ref s1) = sock1 {
                                                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(250), s1.recv(&mut rbuf1)).await {
                                                    if n > 0 {
                                                        resolved_buf = Some(rbuf1[..n].to_vec());
                                                    }
                                                }
                                            }
                                            if resolved_buf.is_none() && secondary != upstream {
                                                stats_c.dns_direct_fallbacks.fetch_add(1, Ordering::Relaxed);
                                                let sock2 = match connect_direct_udp(SocketAddr::from((secondary, 53)), cur_if).await {
                                                    Ok(s) if s.send(&query_owned).await.is_ok() => Some(s),
                                                    _ => None,
                                                };
                                                let _ = tokio::time::timeout(Duration::from_millis(1500), async {
                                                    tokio::select! {
                                                        n = async {
                                                            match sock1.as_ref() {
                                                                Some(s) => match s.recv(&mut rbuf1).await {
                                                                    Ok(n) if n > 0 => n,
                                                                    _ => std::future::pending::<usize>().await,
                                                                },
                                                                None => std::future::pending::<usize>().await,
                                                            }
                                                        } => {
                                                            resolved_buf = Some(rbuf1[..n].to_vec());
                                                        }
                                                        n = async {
                                                            match sock2.as_ref() {
                                                                Some(s) => match s.recv(&mut rbuf2).await {
                                                                    Ok(n) if n > 0 => n,
                                                                    _ => std::future::pending::<usize>().await,
                                                                },
                                                                None => std::future::pending::<usize>().await,
                                                            }
                                                        } => {
                                                            resolved_buf = Some(rbuf2[..n].to_vec());
                                                        }
                                                    }
                                                }).await;
                                            }
                                            if let Some(resp_vec) = resolved_buf {
                                                let resp_slice = resp_vec.as_slice();
                                                let addrs = extract_a_records(resp_slice);
                                                if !addrs.is_empty() {
                                                    if let Ok(mut g) = direct_ips_c.lock() {
                                                        for a in addrs {
                                                            if g.insert(u32::from(a)) {
                                                                stats_c.direct_route_version.fetch_add(1, Ordering::Relaxed);
                                                            }
                                                        }
                                                    }
                                                }
                                                if let Ok(mut dc) = dns_cache_c.lock() {
                                                    if dc.len() >= MAX_DIRECT_DNS_CACHE {
                                                        dc.clear();
                                                    }
                                                    dc.insert(cache_key, (resp_slice.to_vec(), Instant::now()));
                                                }
                                                let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, resp_slice);
                                                tx_dns.send_to_tun(&reply);
                                            } else {
                                                stats_c.dns_direct_timeouts.fetch_add(1, Ordering::Relaxed);
                                                push_error_log(&err_logs_c, &err_throttle_c, start_instant, "dns_direct", "direct dns timeout (primary+backup)".to_string());
                                            }
                                        });
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    let (effective_action, requested_slot, fallback_policy) = if cfg.is_global_mode {
                        (RuleAction::Proxy, 0u8, RuleFallbackPolicy::FallbackToPrimary)
                    } else if FakeIpPool::is_fake_v4(dst_ip) {
                        if let Some(dom) = fake_pool.lookup_v4(dst_ip) {
                            let d = rules.match_domain_decision(dom);
                            (d.action, d.outbound_slot, d.fallback)
                        } else {
                            (RuleAction::Proxy, 0u8, RuleFallbackPolicy::FallbackToPrimary)
                        }
                    } else {
                        (
                            rules.match_ip(IpAddr::V4(dst_ip)),
                            0u8,
                            RuleFallbackPolicy::FallbackToPrimary,
                        )
                    };

                    if effective_action == RuleAction::Reject {
                        continue;
                    }

                    let resolved_slot_opt: Option<u8> = if effective_action == RuleAction::Proxy {
                        match outbound_pool.lock() {
                            Ok(pool) => match pool.resolve_slot(requested_slot, fallback_policy) {
                                Ok(s) => Some(s),
                                Err(OutboundResolveError::PinnedSlotUnavailable(_))
                                | Err(OutboundResolveError::NoPrimaryConfigured) => None,
                            },
                            Err(_) => Some(0),
                        }
                    } else {
                        None
                    };
                    if effective_action == RuleAction::Proxy && resolved_slot_opt.is_none() {
                        continue;
                    }
                    let resolved_slot = resolved_slot_opt.unwrap_or(0);
                    let resolved_is_anytls = if effective_action == RuleAction::Proxy {
                        outbound_pool
                            .lock()
                            .ok()
                            .and_then(|pool| {
                                pool.get(resolved_slot)
                                    .map(|s| matches!(s.backend, OutboundBackend::AnyTls { .. }))
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    };

                    let socks5_active = !resolved_is_anytls
                        && socks5_shared
                            .lock()
                            .map(|g| g.is_some())
                            .unwrap_or(false);
                    if (effective_action == RuleAction::Direct
                        || (effective_action == RuleAction::Proxy && (resolved_is_anytls || socks5_active)))
                        && proto == 6
                    {
                        if effective_action == RuleAction::Proxy && pkt.len() >= ihl + 14 {
                            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                            let tcp_flags = pkt[ihl + 13];
                            if (tcp_flags & 0x02) != 0 {
                                if resolved_is_anytls {
                                    if let Ok(mut am) = anytls_flow_map.lock() {
                                        if am.len() >= MAX_DIRECT_TCP_CONNS * 2 {
                                            am.clear();
                                        }
                                        am.insert((sport, SocketAddr::from((dst_ip, dport))), resolved_slot);
                                    }
                                } else if socks5_active {
                                    if let Ok(mut fs) = socks5_flow_set.lock() {
                                        if fs.len() >= MAX_DIRECT_TCP_CONNS * 2 {
                                            fs.clear();
                                        }
                                        fs.insert((sport, SocketAddr::from((dst_ip, dport))));
                                    }
                                }
                            }
                        }
                        if let Some(ref ltx) = lwip_tx {
                            let _ = ltx.try_send(pkt);
                        }
                        continue;
                    }

                    if effective_action == RuleAction::Direct && proto == 17 && pkt.len() >= ihl + 8 {
                        let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        let key = (IpAddr::V4(src_ip), sport, IpAddr::V4(dst_ip), dport);
                        let payload = &pkt[ihl + 8..];
                        if let Some(entry) = udp_nat.get_mut(&key) {
                            entry.last_used = Instant::now();
                            let _ = entry.sock.send(payload).await;
                        } else if udp_nat.len() < MAX_UDP_NAT_SESSIONS {
                            if let Ok(sock) = connect_direct_udp(SocketAddr::from((dst_ip, dport)), if_index).await {
                                let sock_arc = Arc::new(sock);
                                let _ = sock_arc.send(payload).await;
                                udp_nat.insert(key, UdpNatEntry { sock: Arc::clone(&sock_arc), last_used: Instant::now() });
                                let tx_udp = Arc::clone(&tx);
                                tokio::task::spawn_local(async move {
                                    let mut buf = [0u8; 2048];
                                    loop {
                                        match tokio::time::timeout(Duration::from_secs(60), sock_arc.recv(&mut buf)).await {
                                            Ok(Ok(n)) if n > 0 => {
                                                let reply = wrap_ipv4_udp(dst_ip, src_ip, dport, sport, &buf[..n]);
                                                tx_udp.send_to_tun(&reply);
                                            }
                                            _ => break,
                                        }
                                    }
                                });
                            }
                        } else {
                            stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    // Rewrite FakeIP -> RealIP before WireGuard encapsulation
                    if FakeIpPool::is_fake_v4(dst_ip) {
                        let fkey = u32::from(dst_ip);
                        if let Some(&real_ip) = fake_to_real_v4.get(&fkey) {
                            if let Some((sport, dport)) = extract_v4_ports(&pkt) {
                                if dnat_port_v4.len() >= MAX_DNAT_ENTRIES * 2 {
                                    dnat_port_v4.clear();
                                }
                                dnat_port_v4.insert((u32::from(real_ip), dport, sport), dst_ip);
                            }
                            rewrite_ipv4_addr(&mut pkt, None, Some(real_ip));
                        } else {
                            if pending_fake_pkt_total < MAX_PENDING_FAKE_TOTAL {
                                let q = pending_fake_pkts.entry(fkey).or_insert_with(VecDeque::new);
                                if q.len() < MAX_PENDING_FAKE_PER_IP {
                                    q.push_back(pkt);
                                    pending_fake_pkt_total += 1;
                                } else {
                                    stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                    }

                    let mut trigger_auto_rebind = false;
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        match t.encapsulate(&pkt, &mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if let Err(ref e) = sock.send(enc).await {
                                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                    if is_interface_send_error(e) {
                                        udp_send_err_streak = udp_send_err_streak.saturating_add(1);
                                        if udp_send_err_streak >= 2 && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                            trigger_auto_rebind = true;
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                            }
                            _ => {}
                        }
                    }
                    if trigger_auto_rebind {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        udp_nat.clear();
                        // Fallback to unbound (0) if currently bound to a stale interface index, so iOS routes via live default interface.
                        if if_index > 0 {
                            if_index = 0;
                            if_idx_atomic.store(0, Ordering::Relaxed);
                        }
                        if let Some(addr) = format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port).parse().ok() {
                            if let Ok(u) = connect_direct_udp(addr, if_index).await {
                                warp_udp = Some(Arc::new(u));
                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                    let mut hs = [0u8; 256];
                                    if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, false) {
                                        stamp_reserved(hpkt, cfg.reserved);
                                        let _ = sock.send(hpkt).await;
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", "auto-rebind after send error".to_string());
                            }
                        }
                    }
                } else if ver == 6 && pkt.len() >= 40 {
                    let proto6 = pkt[6];
                    let src_ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap_or([0; 16]));
                    let dst_ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap_or([0; 16]));

                    if proto6 == 17 && pkt.len() >= 48 {
                        let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                        let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                        if dst_port == 53 && (!cfg.is_global_mode || is_primary_anytls) {
                            let dns_payload = &pkt[48..];
                            if let Some(q) = parse_dns_question(dns_payload) {
                                let (action, _dns_slot, mtype) = if cfg.is_global_mode {
                                    (RuleAction::Proxy, 0u8, "global")
                                } else {
                                    let d = rules.match_domain_decision(&q.qname);
                                    (d.action, d.outbound_slot, d.match_kind)
                                };
                                record_routing_log(&logs, &stats, &q.qname, action.label(), mtype);
                                match action {
                                    RuleAction::Reject => {
                                        let resp = build_nxdomain(dns_payload, q.question_end);
                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Proxy => {
                                        let resp = if q.qtype == 1 {
                                            let fip = fake_pool.alloc_v4(&q.qname);
                                            if let Ok(mut dg) = fake_domain_shared.lock() {
                                                if dg.len() > MAX_DNAT_ENTRIES {
                                                    dg.clear();
                                                }
                                                dg.insert(u32::from(fip), q.qname.clone());
                                            }
                                            build_a_response(dns_payload, q.question_end, fip, 30)
                                        } else if q.qtype == 28 && cfg.use_ipv6_fakeip {
                                            let fip6 = fake_pool.alloc_v6(&q.qname);
                                            if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                if dg6.len() > MAX_DNAT_ENTRIES {
                                                    dg6.clear();
                                                }
                                                dg6.insert(fip6.octets(), q.qname.clone());
                                            }
                                            build_aaaa_response(dns_payload, q.question_end, fip6, 30)
                                        } else {
                                            build_nodata(dns_payload, q.question_end)
                                        };
                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Direct => {
                                        stats.dns_direct_queries.fetch_add(1, Ordering::Relaxed);
                                        let upstream = cfg
                                            .direct_dns_servers
                                            .first()
                                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                            .unwrap_or(Ipv4Addr::new(223, 5, 5, 5));
                                        let query_owned = dns_payload.to_vec();
                                        let tx_dns = Arc::clone(&tx);
                                        let stats_c = Arc::clone(&stats);
                                        let cur_if = if_index;
                                        tokio::task::spawn_local(async move {
                                            let mut rbuf = [0u8; 1500];
                                            if let Ok(sock) = connect_direct_udp(SocketAddr::from((upstream, 53)), cur_if).await {
                                                if sock.send(&query_owned).await.is_ok() {
                                                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1200), sock.recv(&mut rbuf)).await {
                                                        if n > 0 {
                                                            let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &rbuf[..n]);
                                                            tx_dns.send_to_tun(&reply);
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                            stats_c.dns_direct_timeouts.fetch_add(1, Ordering::Relaxed);
                                        });
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    let (effective_action6, requested_slot6, fallback_policy6) = if cfg.is_global_mode {
                        (RuleAction::Proxy, 0u8, RuleFallbackPolicy::FallbackToPrimary)
                    } else if FakeIpPool::is_fake_v6(dst_ip6) {
                        if let Some(dom) = fake_pool.lookup_v6(dst_ip6) {
                            let d = rules.match_domain_decision(dom);
                            (d.action, d.outbound_slot, d.fallback)
                        } else {
                            (RuleAction::Proxy, 0u8, RuleFallbackPolicy::FallbackToPrimary)
                        }
                    } else {
                        (
                            rules.match_ip(IpAddr::V6(dst_ip6)),
                            0u8,
                            RuleFallbackPolicy::FallbackToPrimary,
                        )
                    };

                    if effective_action6 == RuleAction::Reject {
                        continue;
                    }

                    let resolved_slot6_opt: Option<u8> = if effective_action6 == RuleAction::Proxy {
                        match outbound_pool.lock() {
                            Ok(pool) => match pool.resolve_slot(requested_slot6, fallback_policy6) {
                                Ok(s) => Some(s),
                                Err(OutboundResolveError::PinnedSlotUnavailable(_))
                                | Err(OutboundResolveError::NoPrimaryConfigured) => None,
                            },
                            Err(_) => Some(0),
                        }
                    } else {
                        None
                    };
                    if effective_action6 == RuleAction::Proxy && resolved_slot6_opt.is_none() {
                        continue;
                    }
                    let resolved_slot6 = resolved_slot6_opt.unwrap_or(0);
                    let resolved_is_anytls6 = if effective_action6 == RuleAction::Proxy {
                        outbound_pool
                            .lock()
                            .ok()
                            .and_then(|pool| {
                                pool.get(resolved_slot6)
                                    .map(|s| matches!(s.backend, OutboundBackend::AnyTls { .. }))
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    let socks5_active6 = !resolved_is_anytls6
                        && socks5_shared
                            .lock()
                            .map(|g| g.is_some())
                            .unwrap_or(false);

                    if (effective_action6 == RuleAction::Direct
                        || (effective_action6 == RuleAction::Proxy && (resolved_is_anytls6 || socks5_active6)))
                        && proto6 == 6
                        && pkt.len() >= 54
                    {
                        if effective_action6 == RuleAction::Proxy {
                            let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
                            let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
                            let tcp_flags = pkt[40 + 13];
                            if (tcp_flags & 0x02) != 0 {
                                if resolved_is_anytls6 {
                                    if let Ok(mut am) = anytls_flow_map.lock() {
                                        if am.len() >= MAX_DIRECT_TCP_CONNS * 2 {
                                            am.clear();
                                        }
                                        am.insert((sport, SocketAddr::from((dst_ip6, dport))), resolved_slot6);
                                    }
                                } else if socks5_active6 {
                                    if let Ok(mut fs) = socks5_flow_set.lock() {
                                        if fs.len() >= MAX_DIRECT_TCP_CONNS * 2 {
                                            fs.clear();
                                        }
                                        fs.insert((sport, SocketAddr::from((dst_ip6, dport))));
                                    }
                                }
                            }
                        }
                        if let Some(ref ltx) = lwip_tx {
                            let _ = ltx.try_send(pkt);
                        }
                        continue;
                    }

                    if effective_action6 == RuleAction::Direct && proto6 == 17 && pkt.len() >= 48 {
                        let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
                        let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
                        let key = (IpAddr::V6(src_ip6), sport, IpAddr::V6(dst_ip6), dport);
                        let payload = &pkt[48..];
                        if let Some(entry) = udp_nat.get_mut(&key) {
                            entry.last_used = Instant::now();
                            let _ = entry.sock.send(payload).await;
                        } else if udp_nat.len() < MAX_UDP_NAT_SESSIONS {
                            if let Ok(sock) = connect_direct_udp(SocketAddr::from((dst_ip6, dport)), if_index).await {
                                let sock_arc = Arc::new(sock);
                                let _ = sock_arc.send(payload).await;
                                udp_nat.insert(key, UdpNatEntry { sock: Arc::clone(&sock_arc), last_used: Instant::now() });
                                let tx_udp = Arc::clone(&tx);
                                tokio::task::spawn_local(async move {
                                    let mut buf = [0u8; 2048];
                                    loop {
                                        match tokio::time::timeout(Duration::from_secs(60), sock_arc.recv(&mut buf)).await {
                                            Ok(Ok(n)) if n > 0 => {
                                                let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dport, sport, &buf[..n]);
                                                tx_udp.send_to_tun(&reply);
                                            }
                                            _ => break,
                                        }
                                    }
                                });
                            }
                        } else {
                            stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    let mut trigger_auto_rebind = false;
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        match t.encapsulate(&pkt, &mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if let Err(ref e) = sock.send(enc).await {
                                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                    if is_interface_send_error(e) {
                                        udp_send_err_streak = udp_send_err_streak.saturating_add(1);
                                        if udp_send_err_streak >= 2 && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                            trigger_auto_rebind = true;
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                            }
                            _ => {}
                        }
                    }
                    if trigger_auto_rebind {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        udp_nat.clear();
                        // Fallback to unbound (0) if currently bound to a stale interface index, so iOS routes via live default interface.
                        if if_index > 0 {
                            if_index = 0;
                            if_idx_atomic.store(0, Ordering::Relaxed);
                        }
                        if let Some(addr) = format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port).parse().ok() {
                            if let Ok(u) = connect_direct_udp(addr, if_index).await {
                                warp_udp = Some(Arc::new(u));
                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                    let mut hs = [0u8; 256];
                                    if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, false) {
                                        stamp_reserved(hpkt, cfg.reserved);
                                        let _ = sock.send(hpkt).await;
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", "auto-rebind after send error".to_string());
                            }
                        }
                    }
                }
            }

            recv_res = async {
                match warp_udp {
                    Some(ref sock) => sock.recv(&mut wg_rx_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(n) = recv_res {
                    if n > 0 {
                        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.last_rx_uptime_ms.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                        if let Some(ref mut t) = tunn {
                            let mut res = t.decapsulate(None, &wg_rx_buf[..n], &mut wg_dec_buf);
                            loop {
                                match res {
                                    TunnResult::WriteToNetwork(enc) => {
                                        stamp_reserved(enc, cfg.reserved);
                                        if let Some(ref sock) = warp_udp {
                                            let _ = sock.send(enc).await;
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::WriteToTunnelV4(plain, _) => {
                                        // Check if this is an internal 1.1.1.1:53 pre-resolution reply
                                        let mut consumed_internal = false;
                                        if plain.len() >= 28 && (plain[0] >> 4) == 4 && plain[9] == 17 {
                                            let ihl = ((plain[0] & 0x0F) as usize) * 4;
                                            if ihl >= 20 && plain.len() >= ihl + 8 {
                                                let sport = u16::from_be_bytes([plain[ihl], plain[ihl + 1]]);
                                                let dport = u16::from_be_bytes([plain[ihl + 2], plain[ihl + 3]]);
                                                if sport == 53 && dport >= INTERNAL_DNS_SPORT_BASE {
                                                    if let Some(pending_entry) = pending_proxy_dns.remove(&dport) {
                                                        let fip = pending_entry.fake_ip;
                                                        let addrs = extract_a_records(&plain[ihl + 8..]);
                                                        if let Some(&real_ip) = addrs.first() {
                                                            let fkey = u32::from(fip);
                                                            fake_to_real_v4.insert(fkey, real_ip);
                                                            dnat_v4.insert(u32::from(real_ip), fip);
                                                            dnat_order.push_back(u32::from(real_ip));
                                                            if let Ok(mut g) = fake_real_shared.lock() {
                                                                g.insert(fkey, real_ip);
                                                            }
                                                            if let Some(mut queued) = pending_fake_pkts.remove(&fkey) {
                                                                pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                                                                while let Some(mut qpkt) = queued.pop_front() {
                                                                    if let Some((sport, dport)) = extract_v4_ports(&qpkt) {
                                                                        dnat_port_v4.insert((u32::from(real_ip), dport, sport), fip);
                                                                    }
                                                                    rewrite_ipv4_addr(&mut qpkt, None, Some(real_ip));
                                                                    if let Some(ref sock) = warp_udp {
                                                                        if let TunnResult::WriteToNetwork(enc) = t.encapsulate(&qpkt, &mut wg_enc_buf) {
                                                                            stamp_reserved(enc, cfg.reserved);
                                                                            let _ = sock.send(enc).await;
                                                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                                            stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        consumed_internal = true;
                                                    }
                                                }
                                            }
                                        }
                                        if !consumed_internal {
                                            if plain.len() >= 20 && (plain[0] >> 4) == 4 {
                                                let real_src = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                                                let mapped = extract_v4_ports(plain)
                                                    .and_then(|(sport, dport)| dnat_port_v4.get(&(u32::from(real_src), sport, dport)).copied())
                                                    .or_else(|| dnat_v4.get(&u32::from(real_src)).copied());
                                                if let Some(fip) = mapped {
                                                    rewrite_ipv4_addr(plain, Some(fip), None);
                                                }
                                            }
                                            tx.send_to_tun(plain);
                                        }
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::WriteToTunnelV6(plain, _) => {
                                        tx.send_to_tun(plain);
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::Err(ref e) => {
                                        stats.wg_decrypt_errors.fetch_add(1, Ordering::Relaxed);
                                        push_error_log(&error_logs, &error_throttle, start_instant, "wg_decap", format!("{e:?}"));
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                } else if let Err(ref e) = recv_res {
                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("recv: {e}"));
                }
            }

            _ = wg_tick.tick() => {
                if !is_sleeping {
                    let mut trigger_auto_rebind = false;
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        match t.update_timers(&mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if let Err(ref e) = sock.send(enc).await {
                                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                    if is_interface_send_error(e) {
                                        udp_send_err_streak = udp_send_err_streak.saturating_add(1);
                                        if udp_send_err_streak >= 2 && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                            trigger_auto_rebind = true;
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                            }
                            _ => {}
                        }
                    }
                    if trigger_auto_rebind {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        udp_nat.clear();
                        if if_index > 0 {
                            if_index = 0;
                            if_idx_atomic.store(0, Ordering::Relaxed);
                        }
                        if let Some(addr) = format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port).parse().ok() {
                            if let Ok(u) = connect_direct_udp(addr, if_index).await {
                                warp_udp = Some(Arc::new(u));
                                if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                    let mut hs = [0u8; 256];
                                    if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, false) {
                                        stamp_reserved(hpkt, cfg.reserved);
                                        let _ = sock.send(hpkt).await;
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", "auto-rebind after timer send error".to_string());
                            }
                        }
                    }
                }
            }

            _ = dns_retry_tick.tick() => {
                if !is_sleeping && !pending_proxy_dns.is_empty() {
                    let now = Instant::now();
                    let mut to_retry: Vec<u16> = Vec::new();
                    let mut to_prune: Vec<u16> = Vec::new();
                    for (&sport, entry) in pending_proxy_dns.iter() {
                        let age = now.duration_since(entry.sent_at);
                        if entry.retries < 2 && age >= Duration::from_millis(600) {
                            to_retry.push(sport);
                        } else if entry.retries >= 2 && age >= Duration::from_secs(4) {
                            to_prune.push(sport);
                        }
                    }
                    for sport in to_retry {
                        if let Some(entry) = pending_proxy_dns.get_mut(&sport) {
                            entry.retries += 1;
                            entry.sent_at = now;
                            let dns_srv = if entry.retries == 1 {
                                Ipv4Addr::new(1, 0, 0, 1)
                            } else {
                                Ipv4Addr::new(1, 1, 1, 1)
                            };
                            let qpkt = wrap_ipv4_udp(warp_local_v4, dns_srv, sport, 53, &entry.dns_payload);
                            if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                                if let TunnResult::WriteToNetwork(enc) = t.encapsulate(&qpkt, &mut wg_enc_buf) {
                                    stamp_reserved(enc, cfg.reserved);
                                    let _ = sock.send(enc).await;
                                }
                            }
                        }
                    }
                    for sport in to_prune {
                        if let Some(entry) = pending_proxy_dns.remove(&sport) {
                            stats.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                            push_error_log(&error_logs, &error_throttle, start_instant, "dns_proxy", "proxy dns query timeout".to_string());
                            if let Some(q) = pending_fake_pkts.remove(&u32::from(entry.fake_ip)) {
                                pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(q.len());
                            }
                        }
                    }
                }
            }

            _ = nat_gc_tick.tick() => {
                let now = Instant::now();
                udp_nat.retain(|_, v| now.duration_since(v.last_used) < Duration::from_secs(60));
                if dnat_order.len() > MAX_DNAT_ENTRIES {
                    while dnat_order.len() > MAX_DNAT_ENTRIES / 2 {
                        if let Some(old_real) = dnat_order.pop_front() {
                            if let Some(old_fake) = dnat_v4.remove(&old_real) {
                                fake_to_real_v4.remove(&u32::from(old_fake));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_start(
    config_json: *const c_char,
    tx_cb: TunTxCallback,
    ctx: *mut c_void,
) -> *mut DSVPNV4Engine {
    if config_json.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(json_str) = CStr::from_ptr(config_json).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(cfg) = serde_json::from_str::<V4EngineConfig>(json_str) else {
        return std::ptr::null_mut();
    };

    let (ingest_tx, ingest_rx) = mpsc::channel::<Vec<u8>>(INGEST_CHANNEL_CAP);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<EngineCmd>();
    let stats = Arc::new(AtomicStats::new());
    let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ROUTING_LOGS)));
    let error_logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ERROR_LOG_ENTRIES)));
    let direct_ips = Arc::new(Mutex::new(HashSet::with_capacity(128)));
    let outbound_pool = Arc::new(Mutex::new(build_outbound_pool(&cfg)));
    let alive = Arc::new(AtomicBool::new(true));

    let tx_sender = Arc::new(TxSender {
        cb: tx_cb,
        ctx: ctx as usize,
        stats: Arc::clone(&stats),
    });

    let stats_c = Arc::clone(&stats);
    let logs_c = Arc::clone(&logs);
    let error_logs_c = Arc::clone(&error_logs);
    let direct_c = Arc::clone(&direct_ips);
    let outbound_pool_c = Arc::clone(&outbound_pool);
    let alive_c = Arc::clone(&alive);

    let handle = std::thread::Builder::new()
        .name("dsvpn-v4-core".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let local = LocalSet::new();
                rt.block_on(local.run_until(run_engine_loop(
                    cfg, ingest_rx, cmd_rx, tx_sender, stats_c, logs_c, error_logs_c, direct_c, outbound_pool_c, alive_c,
                )));
            }
        })
        .ok();

    let Some(join_handle) = handle else {
        return std::ptr::null_mut();
    };

    Box::into_raw(Box::new(DSVPNV4Engine {
        ingest_tx,
        cmd_tx,
        stats,
        logs,
        error_logs,
        direct_ips,
        outbound_pool,
        alive,
        start_instant: Instant::now(),
        join_handle: Some(join_handle),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_stop(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let mut boxed = Box::from_raw(engine);
    boxed.alive.store(false, Ordering::Relaxed);
    let _ = boxed.cmd_tx.send(EngineCmd::Shutdown);
    if let Some(h) = boxed.join_handle.take() {
        let _ = h.join();
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_ingest_packet(
    engine: *mut DSVPNV4Engine,
    pkt: *const u8,
    len: usize,
) -> i32 {
    if engine.is_null() || pkt.is_null() || len == 0 || len > 65_535 {
        return -1;
    }
    let eng = &*engine;
    eng.stats.packets_from_system.fetch_add(1, Ordering::Relaxed);
    let slice = std::slice::from_raw_parts(pkt, len);
    match eng.ingest_tx.try_send(slice.to_vec()) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_reload_rules(
    engine: *mut DSVPNV4Engine,
    idx_path: *const c_char,
    is_global: i32,
    final_action: u8,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let eng = &*engine;
    let path = if idx_path.is_null() {
        None
    } else {
        CStr::from_ptr(idx_path).to_str().ok().map(str::to_string)
    };
    let fa = RuleAction::from_u8(final_action).unwrap_or(RuleAction::Proxy);
    let _ = eng.cmd_tx.send(EngineCmd::ReloadRules {
        idx_path: path,
        is_global: is_global != 0,
        final_action: fa,
    });
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_switch_endpoint(
    engine: *mut DSVPNV4Engine,
    config_json: *const c_char,
) -> i32 {
    if engine.is_null() || config_json.is_null() {
        return -1;
    }
    let Ok(json_str) = CStr::from_ptr(config_json).to_str() else {
        return -1;
    };
    let Ok(cfg) = serde_json::from_str::<V4EngineConfig>(json_str) else {
        return -1;
    };
    let eng = &*engine;
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    if eng.cmd_tx.send(EngineCmd::SwitchEndpoint { cfg, ack: Some(ack_tx) }).is_err() {
        return -1;
    }
    ack_rx.recv_timeout(Duration::from_millis(2500)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_reconnect_udp(engine: *mut DSVPNV4Engine, if_index: u32) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let eng = &*engine;
    if let Ok(pool) = eng.outbound_pool.lock() {
        pool.invalidate_all_anytls(false);
    }
    let _ = eng.cmd_tx.send(EngineCmd::ReconnectUdp { if_index });
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_invalidate_anytls(
    engine: *mut DSVPNV4Engine,
    is_eaddrnotavail: i32,
) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if let Ok(pool) = eng.outbound_pool.lock() {
        pool.invalidate_all_anytls(is_eaddrnotavail != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_resolve_slot(
    engine: *const DSVPNV4Engine,
    requested_slot: u8,
    fallback_policy: u8,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let eng = &*engine;
    let Ok(pool) = eng.outbound_pool.lock() else {
        return -1;
    };
    let policy = RuleFallbackPolicy::from_u8(fallback_policy);
    match pool.resolve_slot(requested_slot, policy) {
        Ok(slot) => slot as i32,
        Err(OutboundResolveError::NoPrimaryConfigured) => -1,
        Err(OutboundResolveError::PinnedSlotUnavailable(_)) => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_set_sleep(engine: *mut DSVPNV4Engine, sleeping: i32) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    let _ = eng.cmd_tx.send(EngineCmd::SetSleep(sleeping != 0));
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_trim_memory(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    let _ = eng.cmd_tx.send(EngineCmd::TrimMemory);
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_get_stats(
    engine: *const DSVPNV4Engine,
    out: *mut DSVPNV4Stats,
) {
    if engine.is_null() || out.is_null() {
        return;
    }
    let eng = &*engine;
    *out = DSVPNV4Stats {
        packets_from_system: eng.stats.packets_from_system.load(Ordering::Relaxed),
        packets_to_system: eng.stats.packets_to_system.load(Ordering::Relaxed),
        rx_bytes: eng.stats.rx_bytes.load(Ordering::Relaxed),
        tx_bytes: eng.stats.tx_bytes.load(Ordering::Relaxed),
        rx_packets: eng.stats.rx_packets.load(Ordering::Relaxed),
        tx_packets: eng.stats.tx_packets.load(Ordering::Relaxed),
        last_rx_uptime_ms: eng.stats.last_rx_uptime_ms.load(Ordering::Relaxed),
        routing_log_version: eng.stats.routing_log_version.load(Ordering::Relaxed),
        direct_route_version: eng.stats.direct_route_version.load(Ordering::Relaxed),
        wg_handshake_failures: eng.stats.wg_handshake_failures.load(Ordering::Relaxed),
        udp_io_errors: eng.stats.udp_io_errors.load(Ordering::Relaxed),
        dns_direct_fallbacks: eng.stats.dns_direct_fallbacks.load(Ordering::Relaxed),
        dns_direct_timeouts: eng.stats.dns_direct_timeouts.load(Ordering::Relaxed),
        dns_proxy_timeouts: eng.stats.dns_proxy_timeouts.load(Ordering::Relaxed),
        tcp_pool_drops: eng.stats.tcp_pool_drops.load(Ordering::Relaxed),
        udp_nat_drops: eng.stats.udp_nat_drops.load(Ordering::Relaxed),
        socks5_errors: eng.stats.socks5_errors.load(Ordering::Relaxed),
        dns_direct_queries: eng.stats.dns_direct_queries.load(Ordering::Relaxed),
        dns_proxy_queries: eng.stats.dns_proxy_queries.load(Ordering::Relaxed),
        uptime_ms: eng.start_instant.elapsed().as_millis() as u64,
        wg_decrypt_errors: eng.stats.wg_decrypt_errors.load(Ordering::Relaxed),
    };
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_routing_logs(
    engine: *const DSVPNV4Engine,
    out_buf: *mut u8,
    cap: usize,
) -> usize {
    if engine.is_null() || out_buf.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.logs.lock() else {
        return 0;
    };
    let entries: Vec<&RoutingLogEntry> = guard.iter().collect();
    let Ok(json) = serde_json::to_vec(&entries) else {
        return 0;
    };
    let n = json.len().min(cap);
    std::ptr::copy_nonoverlapping(json.as_ptr(), out_buf, n);
    n
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_clear_routing_logs(engine: *const DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if let Ok(mut guard) = eng.logs.lock() {
        guard.clear();
        eng.stats.routing_log_version.fetch_add(1, Ordering::Relaxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_error_logs(
    engine: *const DSVPNV4Engine,
    out_buf: *mut u8,
    cap: usize,
) -> usize {
    if engine.is_null() || out_buf.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.error_logs.lock() else {
        return 0;
    };
    if guard.is_empty() {
        return 0;
    }
    let entries: Vec<&ErrorLogEntry> = guard.iter().collect();
    let Ok(json) = serde_json::to_vec(&entries) else {
        return 0;
    };
    let n = json.len().min(cap);
    std::ptr::copy_nonoverlapping(json.as_ptr(), out_buf, n);
    n
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_clear_error_logs(engine: *const DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if let Ok(mut guard) = eng.error_logs.lock() {
        guard.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_direct_ips(
    engine: *const DSVPNV4Engine,
    out_ips: *mut u32,
    cap: usize,
) -> usize {
    if engine.is_null() || out_ips.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.direct_ips.lock() else {
        return 0;
    };
    let mut count = 0usize;
    for &ip in guard.iter() {
        if count >= cap {
            break;
        }
        *out_ips.add(count) = ip;
        count += 1;
    }
    count
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_free_cstr(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lwip_netstack_starts_on_current_thread_tokio() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio");
        rt.block_on(async {
            let (stack, _tcp, _udp) = lwip::NetStack::new().expect("lwip");
            let (_sink, _stream) = stack.split();
        });
    }

    #[test]
    fn ipv4_dnat_rewrite_preserves_valid_checksums() {
        let mut pkt = wrap_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 5),
            54321,
            443,
            b"hello",
        );
        assert!(rewrite_ipv4_addr(&mut pkt, None, Some(Ipv4Addr::new(1, 1, 1, 1))));
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
    }

    #[test]
    fn socks5_connect_handshake_works_with_local_mock() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut greet = [0u8; 4];
                sock.read_exact(&mut greet).await.unwrap();
                assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
                sock.write_all(&[0x05, 0x02]).await.unwrap();

                let mut auth_hdr = [0u8; 2];
                sock.read_exact(&mut auth_hdr).await.unwrap();
                assert_eq!(auth_hdr[0], 0x01);
                let mut u = vec![0u8; auth_hdr[1] as usize];
                sock.read_exact(&mut u).await.unwrap();
                let mut plen = [0u8; 1];
                sock.read_exact(&mut plen).await.unwrap();
                let mut p = vec![0u8; plen[0] as usize];
                sock.read_exact(&mut p).await.unwrap();
                assert_eq!(u, b"dsuser");
                assert_eq!(p, b"dspass");
                sock.write_all(&[0x01, 0x00]).await.unwrap();

                let mut req_hdr = [0u8; 4];
                sock.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
                let mut dlen = [0u8; 1];
                sock.read_exact(&mut dlen).await.unwrap();
                let mut dom = vec![0u8; dlen[0] as usize + 2];
                sock.read_exact(&mut dom).await.unwrap();
                assert_eq!(&dom[..dlen[0] as usize], b"example.com");
                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
            });

            let cfg = Socks5Config {
                host: proxy_addr.ip().to_string(),
                port: proxy_addr.port(),
                user: Some("dsuser".to_string()),
                pass: Some("dspass".to_string()),
            };
            let res = connect_via_socks5(
                &cfg,
                Socks5Target::Domain("example.com".to_string(), 443),
                0,
            )
            .await;
            assert!(res.is_ok());
            server.await.unwrap();
        });
    }

    #[test]
    fn error_log_ring_buffer_caps_and_throttles() {
        let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ERROR_LOG_ENTRIES)));
        let throttle = Arc::new(Mutex::new(HashMap::new()));
        let start = Instant::now();
        push_error_log(&logs, &throttle, start, "socks5", "1.2.3.4:443 -> refused".to_string());
        push_error_log(&logs, &throttle, start, "socks5", "should be throttled".to_string());
        push_error_log(&logs, &throttle, start, "wg_decap", "InvalidMac".to_string());
        let guard = logs.lock().unwrap();
        assert_eq!(guard.len(), 2);
        assert_eq!(guard[0].category, "socks5");
        assert_eq!(guard[1].category, "wg_decap");
    }

    #[test]
    fn outbound_pool_builds_from_v4_engine_config() {
        let json = r#"{
            "private_key_b64": "AAAA",
            "peer_public_key_b64": "BBBB",
            "reserved": [0, 0, 0],
            "endpoint_host": "162.159.192.1",
            "endpoint_port": 2408,
            "is_awg": true,
            "warp_ipv4": "172.16.0.2",
            "warp_ipv6": null,
            "mtu": 1280,
            "is_global_mode": false,
            "final_action": 1,
            "use_ipv6_fakeip": false,
            "block_external_dns": true,
            "allowed_dns_ipv4s": ["1.1.1.1"],
            "direct_dns_servers": ["223.5.5.5"],
            "idx_path": null,
            "if_index": 0,
            "socks5_host": "127.0.0.1",
            "socks5_port": 1080,
            "socks5_user": null,
            "socks5_pass": null,
            "outbound_slots": [
                {
                    "slot": 1,
                    "id": "jp-x5",
                    "label": "JP-Express-X5-01",
                    "kind": "anytls",
                    "server": "jp.example.com",
                    "port": 2577,
                    "password": "pw",
                    "sni": "152734.default.cloudflare.systems",
                    "alpn": ["h2", "http/1.1"],
                    "insecure": true,
                    "udp": true,
                    "idle_check_secs": 30,
                    "idle_timeout_secs": 30,
                    "min_idle_session": 0
                }
            ]
        }"#;
        let cfg: V4EngineConfig = serde_json::from_str(json).expect("parse cfg");
        let pool = build_outbound_pool(&cfg);
        assert!(pool.get(0).unwrap().allows_socks5_double_hop());
        assert!(!pool.get(1).unwrap().allows_socks5_double_hop());
        assert_eq!(pool.resolve_slot(1, RuleFallbackPolicy::StrictReject), Ok(1));
        assert_eq!(
            pool.resolve_slot(2, RuleFallbackPolicy::StrictReject),
            Err(OutboundResolveError::PinnedSlotUnavailable(2))
        );
        assert_eq!(pool.resolve_slot(2, RuleFallbackPolicy::FallbackToPrimary), Ok(0));
    }

    #[test]
    fn outbound_pool_builds_primary_anytls_slot_zero() {
        let json = r#"{
            "private_key_b64": "",
            "peer_public_key_b64": "",
            "reserved": [0, 0, 0],
            "endpoint_host": "127.0.0.1",
            "endpoint_port": 0,
            "is_awg": false,
            "warp_ipv4": "172.16.0.2",
            "warp_ipv6": null,
            "mtu": 1280,
            "is_global_mode": false,
            "final_action": 1,
            "use_ipv6_fakeip": false,
            "block_external_dns": true,
            "allowed_dns_ipv4s": ["1.1.1.1"],
            "direct_dns_servers": ["223.5.5.5"],
            "idx_path": null,
            "if_index": 0,
            "socks5_host": null,
            "socks5_port": 0,
            "socks5_user": null,
            "socks5_pass": null,
            "primary_slot_kind": "anytls",
            "primary_anytls": {
                "slot": 0,
                "id": "glados-us",
                "label": "US-GLaDOS-01",
                "kind": "anytls",
                "server": "us.example.com",
                "port": 2577,
                "password": "pw",
                "sni": "152734.default.cloudflare.systems",
                "alpn": ["h2", "http/1.1"],
                "insecure": true,
                "udp": true,
                "idle_check_secs": 30,
                "idle_timeout_secs": 30,
                "min_idle_session": 0
            },
            "outbound_slots": []
        }"#;
        let cfg: V4EngineConfig = serde_json::from_str(json).expect("parse primary anytls cfg");
        let pool = build_outbound_pool(&cfg);
        assert!(!pool.get(0).unwrap().allows_socks5_double_hop());
        assert_eq!(pool.get(0).unwrap().id, "glados-us");
        assert_eq!(pool.resolve_slot(0, RuleFallbackPolicy::FallbackToPrimary), Ok(0));
    }

    #[test]
    fn interface_send_error_detection() {
        let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        let enetdown = std::io::Error::from_raw_os_error(libc::ENETDOWN);
        let other = std::io::Error::from_raw_os_error(libc::EAGAIN);
        assert!(is_interface_send_error(&enobufs));
        assert!(is_interface_send_error(&enetdown));
        assert!(!is_interface_send_error(&other));
    }
}
