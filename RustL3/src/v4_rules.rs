use daachorse::DoubleArrayAhoCorasick;
use ip_network::{IpNetwork, Ipv4Network};
use ip_network_table::IpNetworkTable;
use memmap2::Mmap;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr};
use crate::outbound::{RuleFallbackPolicy, MAX_OUTBOUND_SLOTS};
use std::path::Path;

const MAGIC: &[u8; 8] = b"DSVPNR02";
const MAX_IDX_BYTES: usize = 64 * 1024 * 1024;
const MAX_GROUPS: usize = 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleAction {
    Direct = 0,
    Proxy = 1,
    Reject = 2,
}

impl RuleAction {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Direct),
            1 => Some(Self::Proxy),
            2 => Some(Self::Reject),
            _ => None,
        }
    }

    #[inline]
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::Reject => "reject",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MatchKind {
    Exact = 0,
    Suffix = 1,
    Keyword = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RuleDecision {
    pub action: RuleAction,
    pub outbound_slot: u8,
    pub fallback: RuleFallbackPolicy,
    pub match_kind: &'static str,
}

#[derive(Copy, Clone, Debug)]
struct RuleTarget {
    group_idx: u16,
    kind: MatchKind,
    action: RuleAction,
    outbound_slot: u8,
    fallback: RuleFallbackPolicy,
}

pub struct RuleEngine {
    pub final_action: RuleAction,
    pub revision: String,
    ip_table: IpNetworkTable<RuleAction>,
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    /// Flattened target list indexed by (start, len) per unique pattern ID.
    target_spans: Vec<(u32, u16)>,
    targets: Vec<RuleTarget>,
}

impl RuleEngine {
    pub fn global(final_action: RuleAction) -> Self {
        Self {
            final_action,
            revision: String::new(),
            ip_table: IpNetworkTable::new(),
            ac: None,
            target_spans: Vec::new(),
            targets: Vec::new(),
        }
    }

    pub fn from_idx_file<P: AsRef<Path>>(path: P, verify_digest: bool) -> Result<Self, String> {
        let file = File::open(path.as_ref()).map_err(|e| format!("open idx failed: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("stat idx failed: {e}"))?;
        let len = meta.len() as usize;
        if !(40..=MAX_IDX_BYTES).contains(&len) {
            return Err("idx size out of bounds".to_string());
        }
        // SAFETY: The file is immutable once atomically renamed by SplitRuleStore.
        let mmap = unsafe { Mmap::map(&file).map_err(|e| format!("mmap failed: {e}"))? };
        Self::from_bytes(&mmap, verify_digest)
    }

    pub fn from_bytes(data: &[u8], verify_digest: bool) -> Result<Self, String> {
        if data.len() < 40 || data.len() > MAX_IDX_BYTES || &data[0..8] != MAGIC {
            return Err("invalid idx header".to_string());
        }
        if verify_digest {
            let mut hasher = Sha256::new();
            hasher.update(&data[40..]);
            let digest = hasher.finalize();
            if &data[8..40] != digest.as_slice() {
                return Err("idx sha256 mismatch".to_string());
            }
        }
        let mut rev = String::with_capacity(64);
        for b in &data[8..40] {
            rev.push_str(&format!("{:02x}", b));
        }

        let mut p = 40usize;
        let take = |p: &mut usize, n: usize| -> Result<usize, String> {
            if n > data.len().saturating_sub(*p) {
                return Err("idx truncated".to_string());
            }
            let start = *p;
            *p += n;
            Ok(start)
        };
        let read_u32 = |p: &mut usize| -> Result<u32, String> {
            let s = take(p, 4)?;
            Ok(u32::from_le_bytes([data[s], data[s + 1], data[s + 2], data[s + 3]]))
        };
        let read_action = |p: &mut usize| -> Result<RuleAction, String> {
            let s = take(p, 1)?;
            RuleAction::from_u8(data[s]).ok_or_else(|| "invalid rule action".to_string())
        };

        let final_action = read_action(&mut p)?;
        // Skip 3 length-prefixed display names
        for _ in 0..3 {
            let n = read_u32(&mut p)? as usize;
            if n > 1024 {
                return Err("name too long".to_string());
            }
            let _ = take(&mut p, n)?;
        }

        let mut ip_table = IpNetworkTable::new();
        for slot in 0..3u8 {
            let action = RuleAction::from_u8(slot).unwrap_or(RuleAction::Direct);
            let n = read_u32(&mut p)? as usize;
            let s = take(&mut p, n.saturating_mul(5))?;
            for j in 0..n {
                let off = s + j * 5;
                let ip_u32 = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
                let prefix = data[off + 4];
                if prefix > 32 {
                    return Err("invalid ipv4 prefix".to_string());
                }
                if let Ok(net) = Ipv4Network::new(Ipv4Addr::from(ip_u32), prefix) {
                    let _ = ip_table.insert(IpNetwork::V4(net), action);
                }
            }
        }

        let group_count = read_u32(&mut p)? as usize;
        if group_count > MAX_GROUPS {
            return Err("too many groups".to_string());
        }

        // Deduplicate patterns for daachorse while preserving group_idx priority order.
        let mut pat_map: HashMap<&str, Vec<RuleTarget>> = HashMap::new();
        let mut unique_pats: Vec<&str> = Vec::new();

        for g_idx in 0..group_count {
            let action = read_action(&mut p)?;
            let slot_byte = data[take(&mut p, 1)?];
            if (slot_byte as usize) >= MAX_OUTBOUND_SLOTS {
                return Err("invalid outbound slot".to_string());
            }
            let fb_byte = data[take(&mut p, 1)?];
            let fallback = RuleFallbackPolicy::from_u8(fb_byte);
            let kinds = [MatchKind::Exact, MatchKind::Suffix, MatchKind::Keyword];
            for kind in kinds {
                let rows = read_u32(&mut p)? as usize;
                let offsets_start = take(&mut p, (rows + 1).saturating_mul(4))?;
                let end_word_off = offsets_start + rows * 4;
                let blob_size = u32::from_le_bytes([
                    data[end_word_off],
                    data[end_word_off + 1],
                    data[end_word_off + 2],
                    data[end_word_off + 3],
                ]) as usize;
                let blob_start = take(&mut p, blob_size)?;

                let mut prev = 0usize;
                for j in 0..rows {
                    let w_off = offsets_start + (j + 1) * 4;
                    let end = u32::from_le_bytes([
                        data[w_off],
                        data[w_off + 1],
                        data[w_off + 2],
                        data[w_off + 3],
                    ]) as usize;
                    if end <= prev || end > blob_size {
                        return Err("corrupt domain offset table".to_string());
                    }
                    let slice = &data[blob_start + prev..blob_start + end];
                    prev = end;
                    if let Ok(pat) = std::str::from_utf8(slice) {
                        if !pat.is_empty() {
                            let target = RuleTarget {
                                group_idx: g_idx as u16,
                                kind,
                                action,
                                outbound_slot: slot_byte,
                                fallback,
                            };
                            if let Some(list) = pat_map.get_mut(pat) {
                                list.push(target);
                            } else {
                                unique_pats.push(pat);
                                pat_map.insert(pat, vec![target]);
                            }
                        }
                    }
                }
            }
        }

        let mut target_spans = Vec::with_capacity(unique_pats.len());
        let mut targets = Vec::with_capacity(unique_pats.len());
        for pat in &unique_pats {
            let start = targets.len() as u32;
            if let Some(list) = pat_map.get(pat) {
                targets.extend_from_slice(list);
                target_spans.push((start, list.len().min(u16::MAX as usize) as u16));
            } else {
                target_spans.push((start, 0));
            }
        }

        let ac = if unique_pats.is_empty() {
            None
        } else {
            let built = DoubleArrayAhoCorasick::<u32>::new(unique_pats.iter().copied())
                .map_err(|e| format!("daachorse build failed: {e}"))?;
            Some(built)
        };

        Ok(Self {
            final_action,
            revision: rev,
            ip_table,
            ac,
            target_spans,
            targets,
        })
    }

    #[inline]
    pub fn insert_dynamic_direct_ip(&mut self, ip: Ipv4Addr) {
        if let Ok(net) = Ipv4Network::new(ip, 32) {
            // Only insert if not already matched by an explicit rule
            if self.ip_table.longest_match(IpAddr::V4(ip)).is_none() {
                let _ = self.ip_table.insert(IpNetwork::V4(net), RuleAction::Direct);
            }
        }
    }

    #[inline]
    pub fn match_ip(&self, ip: IpAddr) -> RuleAction {
        self.ip_table
            .longest_match(ip)
            .map(|(_, &act)| act)
            .unwrap_or(self.final_action)
    }

    /// Evaluates a normalized (lowercase, no trailing dot) domain against all groups in O(domain_len).
    #[inline]
    pub fn match_domain(&self, domain: &str) -> (RuleAction, &'static str) {
        let d = self.match_domain_decision(domain);
        (d.action, d.match_kind)
    }

    #[inline]
    pub fn match_domain_decision(&self, domain: &str) -> RuleDecision {
        let default_decision = RuleDecision {
            action: self.final_action,
            outbound_slot: 0,
            fallback: RuleFallbackPolicy::FallbackToPrimary,
            match_kind: "final",
        };
        let Some(ac) = &self.ac else {
            return default_decision;
        };
        let norm = domain.trim_end_matches('.');
        if norm.is_empty() {
            return default_decision;
        }
        // Stack buffer for lowercase normalization (avoid heap alloc for normal hostnames <= 255 bytes)
        let mut buf = [0u8; 256];
        let lower: &str = if norm.len() <= buf.len() {
            for (i, b) in norm.bytes().enumerate() {
                buf[i] = b.to_ascii_lowercase();
            }
            // SAFETY: input was valid UTF-8 and only ASCII uppercase bytes were lowercased.
            unsafe { std::str::from_utf8_unchecked(&buf[..norm.len()]) }
        } else {
            return default_decision;
        };

        let bytes = lower.as_bytes();
        let dlen = bytes.len();
        let mut best: Option<RuleTarget> = None;

        for m in ac.find_overlapping_iter(lower) {
            let pat_id = m.value() as usize;
            let Some(&(span_start, span_len)) = self.target_spans.get(pat_id) else {
                continue;
            };
            let start = m.start();
            let end = m.end();
            let is_exact = start == 0 && end == dlen;
            let is_suffix = end == dlen && (start == 0 || bytes[start - 1] == b'.');

            let slice = &self.targets[span_start as usize..(span_start as usize + span_len as usize)];
            for &t in slice {
                let valid = match t.kind {
                    MatchKind::Exact => is_exact,
                    MatchKind::Suffix => is_suffix,
                    MatchKind::Keyword => true,
                };
                if !valid {
                    continue;
                }
                match best {
                    None => best = Some(t),
                    Some(prev) => {
                        if (t.group_idx, t.kind) < (prev.group_idx, prev.kind) {
                            best = Some(t);
                        }
                    }
                }
            }
        }

        match best {
            Some(t) => {
                let kind_str = match t.kind {
                    MatchKind::Exact => "exact",
                    MatchKind::Suffix => "suffix",
                    MatchKind::Keyword => "keyword",
                };
                RuleDecision {
                    action: t.action,
                    outbound_slot: t.outbound_slot,
                    fallback: t.fallback,
                    match_kind: kind_str,
                }
            }
            None => default_decision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_idx(
        final_action: RuleAction,
        direct_cidrs: &[(Ipv4Addr, u8)],
        groups: &[(RuleAction, u8, RuleFallbackPolicy, &[&str], &[&str], &[&str])],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(final_action as u8);
        for _ in 0..3 {
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        // slot 0: direct, slot 1: proxy, slot 2: reject
        for slot in 0..3 {
            if slot == 0 {
                body.extend_from_slice(&(direct_cidrs.len() as u32).to_le_bytes());
                for &(ip, prefix) in direct_cidrs {
                    body.extend_from_slice(&u32::from(ip).to_le_bytes());
                    body.push(prefix);
                }
            } else {
                body.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        body.extend_from_slice(&(groups.len() as u32).to_le_bytes());
        for &(action, outbound_slot, fallback, exact, suffix, keyword) in groups {
            body.push(action as u8);
            body.push(outbound_slot);
            body.push(fallback as u8);
            for list in [exact, suffix, keyword] {
                body.extend_from_slice(&(list.len() as u32).to_le_bytes());
                let mut offsets = vec![0u32];
                let mut blob = Vec::new();
                for s in list {
                    blob.extend_from_slice(s.as_bytes());
                    offsets.push(blob.len() as u32);
                }
                for o in offsets {
                    body.extend_from_slice(&o.to_le_bytes());
                }
                body.extend_from_slice(&blob);
            }
        }
        let digest = Sha256::digest(&body);
        let mut out = Vec::with_capacity(40 + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn ac_trie_respects_group_order_and_boundaries() {
        let raw = build_test_idx(
            RuleAction::Proxy,
            &[(Ipv4Addr::new(223, 5, 5, 0), 24)],
            &[
                (RuleAction::Reject, 0, RuleFallbackPolicy::FallbackToPrimary, &["ads.apple.com"], &["doubleclick.net"], &["track"]),
                (RuleAction::Direct, 0, RuleFallbackPolicy::FallbackToPrimary, &["api.apple.com"], &["apple.com", "cn"], &[]),
                (RuleAction::Proxy, 2, RuleFallbackPolicy::StrictReject, &[], &["youtube.com"], &[]),
            ],
        );
        let engine = RuleEngine::from_bytes(&raw, true).expect("valid idx");
        assert_eq!(engine.match_domain("ads.apple.com").0, RuleAction::Reject);
        assert_eq!(engine.match_domain("api.apple.com").0, RuleAction::Direct);
        assert_eq!(engine.match_domain("www.baidu.cn").0, RuleAction::Direct);
        // Suffix boundary check: "notcn" must NOT match suffix "cn"
        assert_eq!(engine.match_domain("example.notcn").0, RuleAction::Proxy);
        assert_eq!(engine.match_domain("metrics-tracker.io").0, RuleAction::Reject);
        assert_eq!(engine.match_ip(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))), RuleAction::Direct);
        assert_eq!(engine.match_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), RuleAction::Proxy);
        let yt = engine.match_domain_decision("www.youtube.com");
        assert_eq!(yt.action, RuleAction::Proxy);
        assert_eq!(yt.outbound_slot, 2);
        assert_eq!(yt.fallback, RuleFallbackPolicy::StrictReject);
    }

    #[test]
    fn duplicate_patterns_across_groups_work() {
        let raw = build_test_idx(
            RuleAction::Direct,
            &[],
            &[
                (RuleAction::Proxy, 1, RuleFallbackPolicy::FallbackToPrimary, &[], &["google.com"], &[]),
                (RuleAction::Direct, 0, RuleFallbackPolicy::FallbackToPrimary, &["google.com"], &[], &[]),
            ],
        );
        let engine = RuleEngine::from_bytes(&raw, true).expect("valid idx");
        // Group 0 suffix beats Group 1 exact per subscription priority!
        assert_eq!(engine.match_domain("google.com").0, RuleAction::Proxy);
    }
}
