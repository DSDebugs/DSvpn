use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_FAKE_IP_ENTRIES: usize = 8192;
const FAKE_V4_BASE: u32 = 0xC612_0000; // 198.18.0.0/15
const FAKE_V4_OFFSET_START: u32 = 2; // 198.18.0.2
const FAKE_V4_OFFSET_END: u32 = 0x0001_FFFE; // 198.19.255.254

pub struct FakeIpPool {
    next_offset: u32,
    v4_to_domain: HashMap<u32, String>,
    domain_to_v4: HashMap<String, u32>,
    v6_to_domain: HashMap<[u8; 16], String>,
    domain_to_v6: HashMap<String, [u8; 16]>,
    v4_order: VecDeque<(u32, String)>,
    v6_order: VecDeque<([u8; 16], String)>,
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            next_offset: FAKE_V4_OFFSET_START,
            v4_to_domain: HashMap::with_capacity(512),
            domain_to_v4: HashMap::with_capacity(512),
            v6_to_domain: HashMap::with_capacity(256),
            domain_to_v6: HashMap::with_capacity(256),
            v4_order: VecDeque::with_capacity(512),
            v6_order: VecDeque::with_capacity(256),
        }
    }

    pub fn clear(&mut self) {
        self.v4_to_domain.clear();
        self.domain_to_v4.clear();
        self.v6_to_domain.clear();
        self.domain_to_v6.clear();
        self.v4_order.clear();
        self.v6_order.clear();
        self.next_offset = FAKE_V4_OFFSET_START;
    }

    pub fn alloc_v4(&mut self, domain: &str) -> Ipv4Addr {
        if let Some(&ip_u32) = self.domain_to_v4.get(domain) {
            return Ipv4Addr::from(ip_u32);
        }
        while self.v4_order.len() >= MAX_FAKE_IP_ENTRIES {
            if let Some((old_ip, old_dom)) = self.v4_order.pop_front() {
                if self.domain_to_v4.get(&old_dom).copied() == Some(old_ip) {
                    self.domain_to_v4.remove(&old_dom);
                }
                self.v4_to_domain.remove(&old_ip);
            }
        }
        let mut attempts = 0u32;
        let ip_u32 = loop {
            let candidate = FAKE_V4_BASE | self.next_offset;
            self.next_offset += 1;
            if self.next_offset > FAKE_V4_OFFSET_END {
                self.next_offset = FAKE_V4_OFFSET_START;
            }
            // Skip .0 and .255 host bytes
            let last_octet = candidate & 0xFF;
            if last_octet == 0 || last_octet == 255 {
                continue;
            }
            if !self.v4_to_domain.contains_key(&candidate) || attempts > MAX_FAKE_IP_ENTRIES as u32 {
                break candidate;
            }
            attempts += 1;
        };
        let dom = domain.to_string();
        self.v4_to_domain.insert(ip_u32, dom.clone());
        self.domain_to_v4.insert(dom.clone(), ip_u32);
        self.v4_order.push_back((ip_u32, dom));
        Ipv4Addr::from(ip_u32)
    }

    pub fn alloc_v6(&mut self, domain: &str) -> Ipv6Addr {
        if let Some(&octets) = self.domain_to_v6.get(domain) {
            return Ipv6Addr::from(octets);
        }
        let v4 = u32::from(self.alloc_v4(domain));
        while self.v6_order.len() >= MAX_FAKE_IP_ENTRIES {
            if let Some((old_ip, old_dom)) = self.v6_order.pop_front() {
                if self.domain_to_v6.get(&old_dom).copied() == Some(old_ip) {
                    self.domain_to_v6.remove(&old_dom);
                }
                self.v6_to_domain.remove(&old_ip);
            }
        }
        // fd00:0198:0018::/48 + low 32 bits = v4
        let mut octets = [0u8; 16];
        octets[0] = 0xfd;
        octets[1] = 0x00;
        octets[2] = 0x01;
        octets[3] = 0x98;
        octets[4] = 0x00;
        octets[5] = 0x18;
        octets[12..16].copy_from_slice(&v4.to_be_bytes());
        let dom = domain.to_string();
        self.v6_to_domain.insert(octets, dom.clone());
        self.domain_to_v6.insert(dom.clone(), octets);
        self.v6_order.push_back((octets, dom));
        Ipv6Addr::from(octets)
    }

    #[inline]
    pub fn lookup_v4(&self, ip: Ipv4Addr) -> Option<&str> {
        self.v4_to_domain.get(&u32::from(ip)).map(String::as_str)
    }

    #[inline]
    pub fn lookup_v6(&self, ip: Ipv6Addr) -> Option<&str> {
        self.v6_to_domain.get(&ip.octets()).map(String::as_str)
    }

    #[inline]
    pub fn is_fake_v4(ip: Ipv4Addr) -> bool {
        (u32::from(ip) & 0xFFFE_0000) == FAKE_V4_BASE
    }

    #[inline]
    pub fn is_fake_v6(ip: Ipv6Addr) -> bool {
        let o = ip.octets();
        o[0] == 0xfd && o[1] == 0x00 && o[2] == 0x01 && o[3] == 0x98 && o[4] == 0x00 && o[5] == 0x18
    }
}

pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

pub fn parse_dns_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Not a query
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::with_capacity(64);
    loop {
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > pkt.len() || labels.len() + len + 1 > 255 {
            return None;
        }
        if !labels.is_empty() {
            labels.push(b'.');
        }
        for &b in &pkt[pos..pos + len] {
            labels.push(b.to_ascii_lowercase());
        }
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let qname = String::from_utf8(labels).ok()?;
    Some(DnsQuestion {
        qname,
        qtype,
        qclass,
        question_end: pos + 4,
    })
}

pub fn build_nxdomain(req: &[u8], question_end: usize) -> Vec<u8> {
    let hdr_end = question_end.min(req.len());
    let mut out = Vec::with_capacity(hdr_end);
    out.extend_from_slice(&req[..hdr_end]);
    if out.len() >= 12 {
        out[2] = 0x81;
        out[3] = 0x83; // QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
        out[6] = 0;
        out[7] = 0; // ANCOUNT=0
        out[8] = 0;
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
    }
    out
}

pub fn build_nodata(req: &[u8], question_end: usize) -> Vec<u8> {
    let hdr_end = question_end.min(req.len());
    let mut out = Vec::with_capacity(hdr_end);
    out.extend_from_slice(&req[..hdr_end]);
    if out.len() >= 12 {
        out[2] = 0x81;
        out[3] = 0x80; // NOERROR, ANCOUNT=0
        out[6] = 0;
        out[7] = 0;
        out[8] = 0;
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
    }
    out
}

pub fn build_a_response(req: &[u8], question_end: usize, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let hdr_end = question_end.min(req.len());
    let mut out = Vec::with_capacity(hdr_end + 16);
    out.extend_from_slice(&req[..hdr_end]);
    if out.len() >= 12 {
        out[2] = 0x81;
        out[3] = 0x80;
        out[6] = 0;
        out[7] = 1; // ANCOUNT=1
        out[8] = 0;
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
    }
    // Name pointer to offset 12 (0xC00C)
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

pub fn build_aaaa_response(req: &[u8], question_end: usize, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    let hdr_end = question_end.min(req.len());
    let mut out = Vec::with_capacity(hdr_end + 28);
    out.extend_from_slice(&req[..hdr_end]);
    if out.len() >= 12 {
        out[2] = 0x81;
        out[3] = 0x80;
        out[6] = 0;
        out[7] = 1;
        out[8] = 0;
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
    }
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

/// Extracts IPv4 A-record addresses from a DNS response packet for dynamic direct-route learning.
pub fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;

    fn skip_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
        let mut jumps = 0;
        while pos < pkt.len() {
            let len = pkt[pos];
            if (len & 0xC0) == 0xC0 {
                return if pos + 2 <= pkt.len() { Some(pos + 2) } else { None };
            }
            if len == 0 {
                return Some(pos + 1);
            }
            pos += 1 + (len as usize);
            jumps += 1;
            if jumps > 64 {
                return None;
            }
        }
        None
    }

    for _ in 0..qdcount.min(4) {
        let Some(next) = skip_name(pkt, pos) else {
            return out;
        };
        pos = next + 4;
        if pos > pkt.len() {
            return out;
        }
    }

    for _ in 0..ancount.min(16) {
        let Some(next) = skip_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]));
        }
        pos += rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_alloc_and_reverse_lookup() {
        let mut pool = FakeIpPool::new();
        let ip1 = pool.alloc_v4("api.github.com");
        assert!(FakeIpPool::is_fake_v4(ip1));
        assert_eq!(pool.alloc_v4("api.github.com"), ip1);
        assert_eq!(pool.lookup_v4(ip1), Some("api.github.com"));

        let ip6 = pool.alloc_v6("api.github.com");
        assert!(FakeIpPool::is_fake_v6(ip6));
        assert_eq!(pool.lookup_v6(ip6), Some("api.github.com"));
    }

    #[test]
    fn parse_and_build_dns_a_response() {
        let mut req = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        req.extend_from_slice(b"\x03www\x05apple\x03com\x00");
        req.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let q = parse_dns_question(&req).expect("valid query");
        assert_eq!(q.qname, "www.apple.com");
        assert_eq!(q.qtype, 1);

        let resp = build_a_response(&req, q.question_end, Ipv4Addr::new(198, 18, 0, 2), 30);
        let addrs = extract_a_records(&resp);
        assert_eq!(addrs, vec![Ipv4Addr::new(198, 18, 0, 2)]);
    }
}
