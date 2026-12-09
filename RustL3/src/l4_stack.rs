use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::slice;

const MAX_L4_PACKET: usize = 65_535;
const MAX_TCP_FLOWS: usize = 256;
const TCP_BUF_SIZE: usize = 32 * 1024;
const MAX_TX_QUEUE: usize = 512;

struct TunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            mtu,
        }
    }
}

struct TunRxToken(Vec<u8>);

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TunTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if self.tx_queue.len() < MAX_TX_QUEUE {
            self.tx_queue.push_back(buf);
        }
        res
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken where Self: 'a;
    type TxToken<'a> = TunTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            TunRxToken(pkt),
            TunTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TX_QUEUE {
            return None;
        }
        Some(TunTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub struct DSVPNL4Stack {
    iface: Interface,
    device: TunDevice,
    sockets: SocketSet<'static>,
    flows: HashMap<u64, SocketHandle>,
    next_flow_id: u64,
}

impl DSVPNL4Stack {
    fn new(mtu: usize) -> Self {
        let clamped_mtu = mtu.clamp(576, 4096);
        let mut device = TunDevice::new(clamped_mtu);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x4453_5650_4E5F_4C34; // "DSVPN_L4"
        let now = Instant::from_millis(0);
        let mut iface = Interface::new(config, &mut device, now);
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 0));
            let _ = ip_addrs.push(IpCidr::new(
                IpAddress::v6(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1),
                0,
            ));
        });
        iface.set_any_ip(true);

        Self {
            iface,
            device,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::with_capacity(64),
            next_flow_id: 1,
        }
    }
}

#[no_mangle]
pub extern "C" fn dsvpn_l4_new(mtu: u16) -> *mut DSVPNL4Stack {
    Box::into_raw(Box::new(DSVPNL4Stack::new(mtu as usize)))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_free(stack: *mut DSVPNL4Stack) {
    if !stack.is_null() {
        drop(Box::from_raw(stack));
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_open_tcp(
    stack: *mut DSVPNL4Stack,
    dst_ip: u32,
    dst_port: u16,
) -> u64 {
    if stack.is_null() || dst_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    let ip = Ipv4Address::from_bits(dst_ip);
    if sock.listen((IpAddress::Ipv4(ip), dst_port)).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_open_tcp_v6(
    stack: *mut DSVPNL4Stack,
    dst_ip_16: *const u8,
    dst_port: u16,
) -> u64 {
    if stack.is_null() || dst_ip_16.is_null() || dst_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(slice::from_raw_parts(dst_ip_16, 16));
    let ip = Ipv6Address::from(octets);
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    if sock.listen((IpAddress::Ipv6(ip), dst_port)).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

/// Active outbound IPv4 TCP client connection (used for in-tunnel DoT, double-hop SOCKS5, and pure-Rust probing).
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_connect_tcp(
    stack: *mut DSVPNL4Stack,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
) -> u64 {
    if stack.is_null() || local_port == 0 || remote_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    let local = (IpAddress::Ipv4(Ipv4Address::from_bits(local_ip)), local_port);
    let remote = (IpAddress::Ipv4(Ipv4Address::from_bits(remote_ip)), remote_port);
    if sock.connect(st.iface.context(), remote, local).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_ingest_packet(
    stack: *mut DSVPNL4Stack,
    pkt: *const u8,
    pkt_len: usize,
) -> i32 {
    if stack.is_null() || pkt.is_null() || pkt_len == 0 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let st = &mut *stack;
    let slice = slice::from_raw_parts(pkt, pkt_len);
    if st.device.rx_queue.len() >= MAX_TX_QUEUE {
        return -1;
    }
    st.device.rx_queue.push_back(slice.to_vec());
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_poll(stack: *mut DSVPNL4Stack, now_ms: i64) -> i32 {
    if stack.is_null() {
        return 0;
    }
    let st = &mut *stack;
    let ts = Instant::from_millis(now_ms.max(0));
    let _ = st.iface.poll(ts, &mut st.device, &mut st.sockets);
    st.device.tx_queue.len() as i32
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_pop_packet(
    stack: *mut DSVPNL4Stack,
    dst: *mut u8,
    dst_cap: usize,
) -> isize {
    if stack.is_null() || dst.is_null() || dst_cap == 0 {
        return -1;
    }
    let st = &mut *stack;
    let Some(pkt) = st.device.tx_queue.pop_front() else {
        return 0;
    };
    if pkt.len() > dst_cap {
        return -1;
    }
    let out = slice::from_raw_parts_mut(dst, dst_cap);
    out[..pkt.len()].copy_from_slice(&pkt);
    pkt.len() as isize
}

/// Returns >0 bytes read, 0 if no data ready yet, -2 if peer sent FIN (EOF), -1 on invalid flow.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_recv(
    stack: *mut DSVPNL4Stack,
    flow_id: u64,
    dst: *mut u8,
    dst_cap: usize,
) -> isize {
    if stack.is_null() || dst.is_null() || dst_cap == 0 {
        return -1;
    }
    let st = &mut *stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
    if !sock.can_recv() {
        return match sock.state() {
            tcp::State::CloseWait
            | tcp::State::Closing
            | tcp::State::LastAck
            | tcp::State::TimeWait
            | tcp::State::Closed => -2,
            _ => 0,
        };
    }
    let out = slice::from_raw_parts_mut(dst, dst_cap);
    match sock.recv_slice(out) {
        Ok(n) => n as isize,
        Err(tcp::RecvError::Finished) => -2,
        Err(tcp::RecvError::InvalidState) => 0,
    }
}

/// Returns >=0 bytes queued, -1 on error / closed.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_send(
    stack: *mut DSVPNL4Stack,
    flow_id: u64,
    src: *const u8,
    src_len: usize,
) -> isize {
    if stack.is_null() || src.is_null() {
        return -1;
    }
    if src_len == 0 {
        return 0;
    }
    let st = &mut *stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
    if !sock.may_send() {
        return -1;
    }
    if !sock.can_send() {
        return 0;
    }
    let data = slice::from_raw_parts(src, src_len);
    match sock.send_slice(data) {
        Ok(n) => n as isize,
        Err(_) => -1,
    }
}

/// Returns: 0 = Closed, 1 = Handshaking, 2 = Established, 3 = Closing, -1 = Missing.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_state(stack: *mut DSVPNL4Stack, flow_id: u64) -> i32 {
    if stack.is_null() {
        return -1;
    }
    let st = &*stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get::<tcp::Socket>(handle);
    match sock.state() {
        tcp::State::Closed => 0,
        tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => 1,
        tcp::State::Established => 2,
        tcp::State::FinWait1
        | tcp::State::FinWait2
        | tcp::State::CloseWait
        | tcp::State::Closing
        | tcp::State::LastAck
        | tcp::State::TimeWait => 3,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_close(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(&handle) = st.flows.get(&flow_id) {
        let sock = st.sockets.get_mut::<tcp::Socket>(handle);
        sock.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_abort(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(handle) = st.flows.remove(&flow_id) {
        let sock = st.sockets.get_mut::<tcp::Socket>(handle);
        sock.abort();
        st.sockets.remove(handle);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_remove(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(handle) = st.flows.remove(&flow_id) {
        st.sockets.remove(handle);
    }
}

// MARK: - Zero-panic TLS SNI, QUIC Initial SNI & HTTP Host Sniffer

/// Parses a TLS ClientHello Handshake message starting at handshake type `0x01`
/// (used directly by QUIC CRYPTO frames and after stripping the 5-byte TLS record header).
pub(crate) fn sniff_tls_handshake_sni(hs: &[u8]) -> Option<&str> {
    if hs.len() < 39 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + hs_len).min(hs.len());
    let mut pos = 4;
    if pos + 34 > end {
        return None;
    }
    pos += 2 + 32; // client_version + random
    let sid_len = *hs.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }
    let comp_len = *hs.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut sp = pos + 2;
            let s_end = (sp + list_len).min(pos + ext_len);
            while sp + 3 <= s_end {
                let name_type = hs[sp];
                let name_len = u16::from_be_bytes([hs[sp + 1], hs[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > s_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    if let Ok(host) = std::str::from_utf8(&hs[sp..sp + name_len]) {
                        return Some(host);
                    }
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn sniff_tls_sni(payload: &[u8]) -> Option<&str> {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let end = (5 + record_len).min(payload.len());
    sniff_tls_handshake_sni(&payload[5..end])
}

fn sniff_http_host(payload: &[u8]) -> Option<&str> {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(&payload[..payload.len().min(2048)]).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case("host:") {
            let mut val = line[5..].trim();
            if let Some(colon) = val.rfind(':') {
                if !val.starts_with('[') && val[colon + 1..].bytes().all(|b| b.is_ascii_digit()) {
                    val = &val[..colon];
                }
            }
            if !val.is_empty() && val.len() <= 253 {
                return Some(val);
            }
            break;
        }
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_sniff_host(
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if payload.is_null() || out_buf.is_null() || payload_len == 0 || out_cap == 0 {
        return 0;
    }
    let data = slice::from_raw_parts(payload, payload_len.min(4096));
    let host = sniff_tls_sni(data).or_else(|| sniff_http_host(data));
    let Some(h) = host else {
        return 0;
    };
    let bytes = h.as_bytes();
    if bytes.len() > out_cap {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_sniff_quic_sni(
    udp_payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if udp_payload.is_null() || out_buf.is_null() || payload_len < 64 || out_cap == 0 {
        return 0;
    }
    let data = slice::from_raw_parts(udp_payload, payload_len.min(4096));
    let Some(host) = crate::quic_sni::sniff_quic_initial_sni(data) else {
        return 0;
    };
    let bytes = host.as_bytes();
    if bytes.len() > out_cap {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

// MARK: - RFC 1624 Incremental IPv4/IPv6 DNAT & TCP RST Builder

#[inline]
fn csum_update_u32(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let mut sum: u32 = (!old_csum) as u32;
    let o_hi = (old_val >> 16) as u32;
    let o_lo = (old_val & 0xFFFF) as u32;
    let n_hi = (new_val >> 16) as u32;
    let n_lo = (new_val & 0xFFFF) as u32;
    sum = sum.wrapping_add((!o_hi) & 0xFFFF).wrapping_add((!o_lo) & 0xFFFF);
    sum = sum.wrapping_add(n_hi).wrapping_add(n_lo);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_ipv4(
    pkt: *mut u8,
    pkt_len: usize,
    new_src_ip: u32,
    new_dst_ip: u32,
) -> i32 {
    if pkt.is_null() || pkt_len < 20 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    if (b[0] >> 4) != 4 {
        return -1;
    }
    let ihl = ((b[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt_len < ihl {
        return -1;
    }
    let proto = b[9];
    let is_frag = (b[6] & 0x3F) != 0 || b[7] != 0;

    if new_src_ip != 0 {
        let old_src = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
        if old_src != new_src_ip {
            b[12..16].copy_from_slice(&new_src_ip.to_be_bytes());
            let ip_csum = u16::from_be_bytes([b[10], b[11]]);
            b[10..12].copy_from_slice(&csum_update_u32(ip_csum, old_src, new_src_ip).to_be_bytes());
            if !is_frag {
                if proto == 6 && pkt_len >= ihl + 18 {
                    let tcp_csum = u16::from_be_bytes([b[ihl + 16], b[ihl + 17]]);
                    b[ihl + 16..ihl + 18]
                        .copy_from_slice(&csum_update_u32(tcp_csum, old_src, new_src_ip).to_be_bytes());
                } else if proto == 17 && pkt_len >= ihl + 8 {
                    let udp_csum = u16::from_be_bytes([b[ihl + 6], b[ihl + 7]]);
                    if udp_csum != 0 {
                        let mut updated = csum_update_u32(udp_csum, old_src, new_src_ip);
                        if updated == 0 {
                            updated = 0xFFFF;
                        }
                        b[ihl + 6..ihl + 8].copy_from_slice(&updated.to_be_bytes());
                    }
                }
            }
        }
    }

    if new_dst_ip != 0 {
        let old_dst = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
        if old_dst != new_dst_ip {
            b[16..20].copy_from_slice(&new_dst_ip.to_be_bytes());
            let ip_csum = u16::from_be_bytes([b[10], b[11]]);
            b[10..12].copy_from_slice(&csum_update_u32(ip_csum, old_dst, new_dst_ip).to_be_bytes());
            if !is_frag {
                if proto == 6 && pkt_len >= ihl + 18 {
                    let tcp_csum = u16::from_be_bytes([b[ihl + 16], b[ihl + 17]]);
                    b[ihl + 16..ihl + 18]
                        .copy_from_slice(&csum_update_u32(tcp_csum, old_dst, new_dst_ip).to_be_bytes());
                } else if proto == 17 && pkt_len >= ihl + 8 {
                    let udp_csum = u16::from_be_bytes([b[ihl + 6], b[ihl + 7]]);
                    if udp_csum != 0 {
                        let mut updated = csum_update_u32(udp_csum, old_dst, new_dst_ip);
                        if updated == 0 {
                            updated = 0xFFFF;
                        }
                        b[ihl + 6..ihl + 8].copy_from_slice(&updated.to_be_bytes());
                    }
                }
            }
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_ipv6(
    pkt: *mut u8,
    pkt_len: usize,
    new_src_16: *const u8,
    new_dst_16: *const u8,
) -> i32 {
    if pkt.is_null() || pkt_len < 40 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    if (b[0] >> 4) != 6 {
        return -1;
    }
    let proto = b[6];
    let update_l4 = |buf: &mut [u8], old_addr: &[u8; 16], new_addr: &[u8; 16]| {
        if proto == 6 && buf.len() >= 58 {
            let mut csum = u16::from_be_bytes([buf[56], buf[57]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            buf[56..58].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 17 && buf.len() >= 48 {
            let mut csum = u16::from_be_bytes([buf[46], buf[47]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            if csum == 0 {
                csum = 0xFFFF;
            }
            buf[46..48].copy_from_slice(&csum.to_be_bytes());
        }
    };

    if !new_src_16.is_null() {
        let mut old_src = [0u8; 16];
        let mut new_src = [0u8; 16];
        old_src.copy_from_slice(&b[8..24]);
        new_src.copy_from_slice(slice::from_raw_parts(new_src_16, 16));
        if old_src != new_src {
            b[8..24].copy_from_slice(&new_src);
            update_l4(b, &old_src, &new_src);
        }
    }

    if !new_dst_16.is_null() {
        let mut old_dst = [0u8; 16];
        let mut new_dst = [0u8; 16];
        old_dst.copy_from_slice(&b[24..40]);
        new_dst.copy_from_slice(slice::from_raw_parts(new_dst_16, 16));
        if old_dst != new_dst {
            b[24..40].copy_from_slice(&new_dst);
            update_l4(b, &old_dst, &new_dst);
        }
    }
    0
}

fn internet_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_build_tcp_rst(
    req: *const u8,
    req_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> usize {
    if req.is_null() || dst.is_null() || req_len < 40 || dst_cap < 40 {
        return 0;
    }
    let r = slice::from_raw_parts(req, req_len);
    if (r[0] >> 4) != 4 || r[9] != 6 {
        return 0;
    }
    let ihl = ((r[0] & 0x0F) as usize) * 4;
    if ihl < 20 || req_len < ihl + 20 {
        return 0;
    }
    let flags = r[ihl + 13];
    if (flags & 0x04) != 0 {
        return 0; // Never RST a RST
    }
    let tcp_hdr_len = ((r[ihl + 12] >> 4) as usize) * 4;
    let payload_len = req_len.saturating_sub(ihl + tcp_hdr_len);
    let seq = u32::from_be_bytes([r[ihl + 4], r[ihl + 5], r[ihl + 6], r[ihl + 7]]);
    let ack = u32::from_be_bytes([r[ihl + 8], r[ihl + 9], r[ihl + 10], r[ihl + 11]]);
    let has_syn = (flags & 0x02) != 0;
    let has_ack = (flags & 0x10) != 0;

    let out = slice::from_raw_parts_mut(dst, 40);
    out.fill(0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(&r[16..20]); // swap src/dst IP
    out[16..20].copy_from_slice(&r[12..16]);
    let ip_csum = internet_checksum(&out[0..20], 0);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    out[20..22].copy_from_slice(&r[ihl + 2..ihl + 4]); // swap src/dst port
    out[22..24].copy_from_slice(&r[ihl..ihl + 2]);
    let ack_num = seq.wrapping_add(payload_len as u32).wrapping_add(if has_syn { 1 } else { 0 });
    if has_ack {
        out[24..28].copy_from_slice(&ack.to_be_bytes());
        out[33] = 0x04; // RST
    } else {
        out[24..28].copy_from_slice(&0u32.to_be_bytes());
        out[28..32].copy_from_slice(&ack_num.to_be_bytes());
        out[33] = 0x14; // RST | ACK
    }
    out[32] = 0x50; // data offset = 5 (20 bytes)
    let mut pseudo: u32 = 0;
    pseudo += u16::from_be_bytes([out[12], out[13]]) as u32;
    pseudo += u16::from_be_bytes([out[14], out[15]]) as u32;
    pseudo += u16::from_be_bytes([out[16], out[17]]) as u32;
    pseudo += u16::from_be_bytes([out[18], out[19]]) as u32;
    pseudo += 6u32 + 20u32;
    let tcp_csum = internet_checksum(&out[20..40], pseudo);
    out[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    40
}

/// Returns the current number of allocated smoltcp TCP flows.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_active_flow_count(stack: *const DSVPNL4Stack) -> usize {
    if stack.is_null() {
        return 0;
    }
    (&*stack).flows.len()
}

/// Reclaims smoltcp TCP buffers and excess queued TX packets under iOS memory pressure.
/// Removes closed/time-wait flows first, then aborts oldest flows until at most `max_flows_keep` remain.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_purge_under_pressure(
    stack: *mut DSVPNL4Stack,
    max_flows_keep: usize,
) -> usize {
    if stack.is_null() {
        return 0;
    }
    let st = &mut *stack;
    let mut reclaimed: usize = 0;

    // Pass 1: remove already-closed or closing flows first.
    let closed_ids: Vec<u64> = st
        .flows
        .iter()
        .filter_map(|(&fid, &handle)| {
            let sock = st.sockets.get::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing => Some(fid),
                _ => None,
            }
        })
        .collect();
    for fid in closed_ids {
        if let Some(handle) = st.flows.remove(&fid) {
            st.sockets.remove(handle);
            reclaimed += 1;
        }
    }

    // Pass 2: if still above target budget, abort oldest flows (smallest flow_id).
    if st.flows.len() > max_flows_keep {
        let mut ids: Vec<u64> = st.flows.keys().copied().collect();
        ids.sort_unstable();
        let excess = st.flows.len() - max_flows_keep;
        for fid in ids.into_iter().take(excess) {
            if let Some(handle) = st.flows.remove(&fid) {
                {
                    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
                    sock.abort();
                }
                st.sockets.remove(handle);
                reclaimed += 1;
            }
        }
    }

    // Trim oversized pending queues under pressure.
    if st.device.tx_queue.len() > 64 {
        st.device.tx_queue.truncate(64);
        st.device.tx_queue.shrink_to_fit();
    }
    if st.device.rx_queue.len() > 64 {
        st.device.rx_queue.truncate(64);
        st.device.rx_queue.shrink_to_fit();
    }
    reclaimed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_l4_stack_lifecycle_and_memory_pressure_purge() {
        unsafe {
            assert_eq!(dsvpn_l4_active_flow_count(std::ptr::null()), 0);
            assert_eq!(dsvpn_l4_purge_under_pressure(std::ptr::null_mut(), 0), 0);

            let stack = dsvpn_l4_new(1280);
            assert!(!stack.is_null());

            let dst_v4 = u32::from_be_bytes([198, 18, 0, 10]);
            let f1 = dsvpn_l4_open_tcp(stack, dst_v4, 443);
            let f2 = dsvpn_l4_open_tcp(stack, dst_v4, 8443);
            let dst_v6: [u8; 16] = [0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
            let f3 = dsvpn_l4_open_tcp_v6(stack, dst_v6.as_ptr(), 443);
            assert!(f1 > 0 && f2 > f1 && f3 > f2);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 3);

            // Purge down to 1 flow -> should reclaim oldest 2 flows (f1, f2), keeping f3.
            let reclaimed = dsvpn_l4_purge_under_pressure(stack, 1);
            assert_eq!(reclaimed, 2);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 1);

            // Purge all remaining flows.
            let reclaimed_all = dsvpn_l4_purge_under_pressure(stack, 0);
            assert_eq!(reclaimed_all, 1);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 0);

            dsvpn_l4_free(stack);
        }
    }

    #[test]
    fn test_ipv4_dnat_rewrite_and_checksum() {
        // Minimal 20-byte IPv4 + 20-byte TCP SYN packet
        let mut pkt = [0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 5]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02; // SYN

        let new_dst = u32::from_be_bytes([1, 1, 1, 1]);
        unsafe {
            let rc = dsvpn_l4_rewrite_ipv4(pkt.as_mut_ptr(), pkt.len(), 0, new_dst);
            assert_eq!(rc, 1);
        }
        assert_eq!(&pkt[12..16], &[172, 16, 0, 2]);
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
        // Verifying IPv4 header checksum sums to 0 when including checksum field
        assert_eq!(internet_checksum(&pkt[0..20], 0), 0);
    }

    #[test]
    fn test_ipv6_dnat_rewrite_and_checksum() {
        // 40-byte IPv6 + 20-byte TCP SYN packet
        let mut pkt = [0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6; // Next Header = TCP
        pkt[7] = 64;
        let src6: [u8; 16] = [0xfd, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let fake6: [u8; 16] = [0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let real6: [u8; 16] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        pkt[8..24].copy_from_slice(&src6);
        pkt[24..40].copy_from_slice(&fake6);
        pkt[40..42].copy_from_slice(&51234u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = 0x02;

        unsafe {
            let rc = dsvpn_l4_rewrite_ipv6(pkt.as_mut_ptr(), pkt.len(), std::ptr::null(), real6.as_ptr());
            assert_eq!(rc, 1);
        }
        assert_eq!(&pkt[8..24], &src6);
        assert_eq!(&pkt[24..40], &real6);
        assert_ne!(u16::from_be_bytes([pkt[56], pkt[57]]), 0);
    }

    #[test]
    fn test_sniff_http_host_and_build_tcp_rst() {
        let http_req = b"GET / HTTP/1.1
Host: example.org:8080
User-Agent: test

";
        let mut out = [0u8; 128];
        unsafe {
            let n = dsvpn_l4_sniff_host(http_req.as_ptr(), http_req.len(), out.as_mut_ptr(), out.len());
            assert_eq!(std::str::from_utf8(&out[..n]).unwrap(), "example.org");
        }

        // Build SYN and verify RST|ACK reply swaps endpoints and sets ack = seq + 1
        let mut syn = [0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[9] = 6;
        syn[12..16].copy_from_slice(&[10, 0, 0, 2]);
        syn[16..20].copy_from_slice(&[93, 184, 216, 34]);
        syn[20..22].copy_from_slice(&40000u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[24..28].copy_from_slice(&1000u32.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02; // SYN

        let mut rst = [0u8; 64];
        unsafe {
            let n = dsvpn_l4_build_tcp_rst(syn.as_ptr(), syn.len(), rst.as_mut_ptr(), rst.len());
            assert_eq!(n, 40);
        }
        assert_eq!(&rst[12..16], &[93, 184, 216, 34]);
        assert_eq!(&rst[16..20], &[10, 0, 0, 2]);
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 443);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 40000);
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 1001);
        assert_eq!(rst[33], 0x14); // RST | ACK
    }
}
