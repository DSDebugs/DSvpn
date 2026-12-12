use crate::anytls::pool::AnyTlsSessionPool;
use crate::anytls::AnyTlsConfig;
use std::sync::Arc;

pub const MAX_OUTBOUND_SLOTS: usize = 5;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleFallbackPolicy {
    FallbackToPrimary = 0,
    StrictReject = 1,
}

impl RuleFallbackPolicy {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::StrictReject,
            _ => Self::FallbackToPrimary,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutboundResolveError {
    NoPrimaryConfigured,
    PinnedSlotUnavailable(u8),
}

pub enum OutboundBackend {
    Warp {
        is_awg: bool,
        endpoint: String,
        socks5_enabled: bool,
    },
    AnyTls {
        pool: Arc<AnyTlsSessionPool>,
    },
}

pub struct OutboundSlot {
    pub id: String,
    pub label: String,
    pub backend: OutboundBackend,
}

impl OutboundSlot {
    pub fn warp(id: String, label: String, is_awg: bool, endpoint: String, socks5_enabled: bool) -> Self {
        Self {
            id,
            label,
            backend: OutboundBackend::Warp {
                is_awg,
                endpoint,
                socks5_enabled,
            },
        }
    }

    pub fn anytls(id: String, label: String, config: AnyTlsConfig) -> Self {
        Self {
            id,
            label,
            backend: OutboundBackend::AnyTls {
                pool: Arc::new(AnyTlsSessionPool::new(config)),
            },
        }
    }

    /// Q3: SOCKS5 double-hop applies ONLY to WARP WG/AWG slots; AnyTLS always bypasses SOCKS5.
    #[inline]
    pub fn allows_socks5_double_hop(&self) -> bool {
        match &self.backend {
            OutboundBackend::Warp { socks5_enabled, .. } => *socks5_enabled,
            OutboundBackend::AnyTls { .. } => false,
        }
    }
}

/// 5-Slot OutboundPool:
/// - Slot 0: Primary active tunnel outbound
/// - Slot 1..=4: Per-rule pinned outbounds (e.g. GLaDOS AnyTLS nodes or dedicated WARP lines)
pub struct OutboundPool {
    slots: [Option<OutboundSlot>; MAX_OUTBOUND_SLOTS],
}

impl Default for OutboundPool {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundPool {
    pub fn new() -> Self {
        Self {
            slots: [None, None, None, None, None],
        }
    }

    pub fn set_slot(&mut self, index: u8, slot: Option<OutboundSlot>) -> Result<(), String> {
        let idx = index as usize;
        if idx >= MAX_OUTBOUND_SLOTS {
            return Err(format!("outbound slot {index} out of range 0..5"));
        }
        self.slots[idx] = slot;
        Ok(())
    }

    pub fn get(&self, index: u8) -> Option<&OutboundSlot> {
        self.slots.get(index as usize).and_then(|s| s.as_ref())
    }

    /// Resolves a rule's requested slot (`0` = Follow Primary, `1..=4` = Pinned Slot)
    /// applying Q5 fallback semantics when a pinned node is unavailable/deleted.
    #[inline]
    pub fn resolve_slot(
        &self,
        requested_slot: u8,
        fallback: RuleFallbackPolicy,
    ) -> Result<u8, OutboundResolveError> {
        if requested_slot == 0 {
            return if self.slots[0].is_some() {
                Ok(0)
            } else {
                Err(OutboundResolveError::NoPrimaryConfigured)
            };
        }
        let idx = requested_slot as usize;
        if idx < MAX_OUTBOUND_SLOTS && self.slots[idx].is_some() {
            return Ok(requested_slot);
        }
        match fallback {
            RuleFallbackPolicy::FallbackToPrimary => {
                if self.slots[0].is_some() {
                    Ok(0)
                } else {
                    Err(OutboundResolveError::NoPrimaryConfigured)
                }
            }
            RuleFallbackPolicy::StrictReject => {
                Err(OutboundResolveError::PinnedSlotUnavailable(requested_slot))
            }
        }
    }

    pub fn set_if_index(&self, if_index: u32) {
        for slot in self.slots.iter().flatten() {
            if let OutboundBackend::AnyTls { pool } = &slot.backend {
                pool.set_if_index(if_index);
            }
        }
    }

    pub fn invalidate_all_anytls(&self, is_eaddrnotavail: bool) {
        for slot in self.slots.iter().flatten() {
            if let OutboundBackend::AnyTls { pool } = &slot.backend {
                pool.invalidate_all(is_eaddrnotavail);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbound_pool_5_slots_and_q5_fallback() {
        let mut pool = OutboundPool::new();
        assert_eq!(
            pool.resolve_slot(0, RuleFallbackPolicy::FallbackToPrimary),
            Err(OutboundResolveError::NoPrimaryConfigured)
        );

        pool.set_slot(
            0,
            Some(OutboundSlot::warp(
                "primary".into(),
                "AWG".into(),
                true,
                "162.159.192.1:2408".into(),
                true,
            )),
        )
        .unwrap();

        pool.set_slot(
            1,
            Some(OutboundSlot::anytls(
                "glados-jp".into(),
                "JP-Express-X5-TLS-1".into(),
                AnyTlsConfig {
                    server: "jp.example.com".into(),
                    port: 2577,
                    password: "pw".into(),
                    sni: "sni.example.com".into(),
                    insecure: true,
                    ..AnyTlsConfig::default()
                },
            )),
        )
        .unwrap();

        assert!(pool.get(0).unwrap().allows_socks5_double_hop());
        assert!(!pool.get(1).unwrap().allows_socks5_double_hop());

        assert_eq!(
            pool.resolve_slot(1, RuleFallbackPolicy::StrictReject),
            Ok(1)
        );
        // Slot 2 is unconfigured (e.g. deleted pinned node):
        assert_eq!(
            pool.resolve_slot(2, RuleFallbackPolicy::FallbackToPrimary),
            Ok(0)
        );
        assert_eq!(
            pool.resolve_slot(2, RuleFallbackPolicy::StrictReject),
            Err(OutboundResolveError::PinnedSlotUnavailable(2))
        );
    }
}
