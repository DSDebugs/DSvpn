use crate::l4_stack::MAX_L4_PACKET;
use std::slice;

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
    let is_frag = (b[6] & 0x1F) != 0 || b[7] != 0;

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
    let mut proto = b[6];
    let mut l4_off = 40usize;
    let mut is_non_first_frag = false;
    for _ in 0..8 {
        match proto {
            0 | 43 | 60 => {
                // Hop-by-Hop, Routing, Destination Options
                if l4_off + 2 > b.len() {
                    break;
                }
                let next_hdr = b[l4_off];
                let ext_len = ((b[l4_off + 1] as usize) + 1) * 8;
                if l4_off + ext_len > b.len() {
                    break;
                }
                proto = next_hdr;
                l4_off += ext_len;
            }
            44 => {
                // Fragment header (8 bytes)
                if l4_off + 8 > b.len() {
                    break;
                }
                let next_hdr = b[l4_off];
                let frag_off = ((b[l4_off + 2] as u16) << 5) | ((b[l4_off + 3] as u16) >> 3);
                if frag_off != 0 {
                    is_non_first_frag = true;
                    break;
                }
                proto = next_hdr;
                l4_off += 8;
            }
            _ => break,
        }
    }
    let update_l4 = |buf: &mut [u8], old_addr: &[u8; 16], new_addr: &[u8; 16]| {
        if is_non_first_frag {
            return;
        }
        if proto == 6 && buf.len() >= l4_off + 18 {
            let mut csum = u16::from_be_bytes([buf[l4_off + 16], buf[l4_off + 17]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            buf[l4_off + 16..l4_off + 18].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 17 && buf.len() >= l4_off + 8 {
            let mut csum = u16::from_be_bytes([buf[l4_off + 6], buf[l4_off + 7]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            if csum == 0 {
                csum = 0xFFFF;
            }
            buf[l4_off + 6..l4_off + 8].copy_from_slice(&csum.to_be_bytes());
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

pub(crate) fn internet_checksum(data: &[u8], initial: u32) -> u16 {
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

