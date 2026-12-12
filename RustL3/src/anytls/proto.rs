use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const UOT_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::V4(ip, port) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::V6(ip, port) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                let b = host.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    return Err("anytls domain length out of range".to_string());
                }
                out.push(0x03);
                out.push(b.len() as u8);
                out.extend_from_slice(b);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), String> {
        if buf.is_empty() {
            return Err("empty target addr".to_string());
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    return Err("truncated ipv4 target".to_string());
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::V4(ip, port), 7))
            }
            0x04 => {
                if buf.len() < 19 {
                    return Err("truncated ipv6 target".to_string());
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::V6(Ipv6Addr::from(oct), port), 19))
            }
            0x03 => {
                if buf.len() < 2 {
                    return Err("truncated domain len".to_string());
                }
                let dlen = buf[1] as usize;
                if dlen == 0 || buf.len() < 2 + dlen + 2 {
                    return Err("truncated domain target".to_string());
                }
                let host = std::str::from_utf8(&buf[2..2 + dlen])
                    .map_err(|_| "invalid utf8 domain".to_string())?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
                Ok((Self::Domain(host, port), 4 + dlen))
            }
            other => Err(format!("unsupported atyp 0x{other:02x}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyTlsFrame {
    Waste(Vec<u8>),
    Syn { sid: u32 },
    Psh { sid: u32, data: Vec<u8> },
    Fin { sid: u32 },
    Settings(String),
    Alert(String),
    UpdatePaddingScheme(Vec<u8>),
    SynAck { sid: u32, error: Option<String> },
    HeartRequest { sid: u32 },
    HeartResponse { sid: u32 },
    ServerSettings(String),
}

impl AnyTlsFrame {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::Waste(pad) => {
                if pad.len() > u16::MAX as usize {
                    return Err("waste payload too large".to_string());
                }
                out.push(CMD_WASTE);
                out.extend_from_slice(&(pad.len() as u16).to_be_bytes());
                out.extend_from_slice(pad);
            }
            Self::Syn { sid } => {
                out.push(CMD_SYN);
                out.extend_from_slice(&sid.to_be_bytes());
            }
            Self::Psh { sid, data } => {
                if data.len() > u16::MAX as usize {
                    return Err("psh payload too large".to_string());
                }
                out.push(CMD_PSH);
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Fin { sid } => {
                out.push(CMD_FIN);
                out.extend_from_slice(&sid.to_be_bytes());
            }
            Self::Settings(s) => {
                let b = s.as_bytes();
                if b.len() > u16::MAX as usize {
                    return Err("settings too large".to_string());
                }
                out.push(CMD_SETTINGS);
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                out.extend_from_slice(b);
            }
            Self::Alert(s) => {
                let b = s.as_bytes();
                if b.len() > u16::MAX as usize {
                    return Err("alert too large".to_string());
                }
                out.push(CMD_ALERT);
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                out.extend_from_slice(b);
            }
            Self::UpdatePaddingScheme(raw) => {
                if raw.len() > u16::MAX as usize {
                    return Err("padding scheme too large".to_string());
                }
                out.push(CMD_UPDATE_PADDING_SCHEME);
                out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
                out.extend_from_slice(raw);
            }
            Self::SynAck { sid, error } => {
                let err_bytes = error.as_deref().unwrap_or("").as_bytes();
                if err_bytes.len() > u16::MAX as usize {
                    return Err("synack error too large".to_string());
                }
                out.push(CMD_SYNACK);
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&(err_bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(err_bytes);
            }
            Self::HeartRequest { sid } => {
                out.push(CMD_HEART_REQUEST);
                out.extend_from_slice(&sid.to_be_bytes());
            }
            Self::HeartResponse { sid } => {
                out.push(CMD_HEART_RESPONSE);
                out.extend_from_slice(&sid.to_be_bytes());
            }
            Self::ServerSettings(s) => {
                let b = s.as_bytes();
                if b.len() > u16::MAX as usize {
                    return Err("server settings too large".to_string());
                }
                out.push(CMD_SERVER_SETTINGS);
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, String> {
        if buf.is_empty() {
            return Ok(None);
        }
        let cmd = buf[0];
        match cmd {
            CMD_WASTE => {
                if buf.len() < 3 {
                    return Ok(None);
                }
                let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                if buf.len() < 3 + len {
                    return Ok(None);
                }
                Ok(Some((Self::Waste(buf[3..3 + len].to_vec()), 3 + len)))
            }
            CMD_SYN => {
                if buf.len() < 5 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                Ok(Some((Self::Syn { sid }, 5)))
            }
            CMD_PSH => {
                if buf.len() < 7 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                if buf.len() < 7 + len {
                    return Ok(None);
                }
                Ok(Some((
                    Self::Psh {
                        sid,
                        data: buf[7..7 + len].to_vec(),
                    },
                    7 + len,
                )))
            }
            CMD_FIN => {
                if buf.len() < 5 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                Ok(Some((Self::Fin { sid }, 5)))
            }
            CMD_SETTINGS | CMD_ALERT | CMD_SERVER_SETTINGS => {
                if buf.len() < 3 {
                    return Ok(None);
                }
                let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                if buf.len() < 3 + len {
                    return Ok(None);
                }
                let text = String::from_utf8_lossy(&buf[3..3 + len]).into_owned();
                let frame = match cmd {
                    CMD_SETTINGS => Self::Settings(text),
                    CMD_ALERT => Self::Alert(text),
                    _ => Self::ServerSettings(text),
                };
                Ok(Some((frame, 3 + len)))
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if buf.len() < 3 {
                    return Ok(None);
                }
                let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                if buf.len() < 3 + len {
                    return Ok(None);
                }
                Ok(Some((
                    Self::UpdatePaddingScheme(buf[3..3 + len].to_vec()),
                    3 + len,
                )))
            }
            CMD_SYNACK => {
                if buf.len() < 7 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                if buf.len() < 7 + len {
                    return Ok(None);
                }
                let error = if len == 0 {
                    None
                } else {
                    Some(String::from_utf8_lossy(&buf[7..7 + len]).into_owned())
                };
                Ok(Some((Self::SynAck { sid, error }, 7 + len)))
            }
            CMD_HEART_REQUEST => {
                if buf.len() < 5 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                Ok(Some((Self::HeartRequest { sid }, 5)))
            }
            CMD_HEART_RESPONSE => {
                if buf.len() < 5 {
                    return Ok(None);
                }
                let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                Ok(Some((Self::HeartResponse { sid }, 5)))
            }
            other => Err(format!("unknown anytls cmd {other}")),
        }
    }
}

/// Builds the AnyTLS client authentication header:
/// `sha256(password) [32B] || padding_len [2B BE] || padding [padding_len B]`.
pub fn build_auth_header(password: &str, padding_len: u16) -> Vec<u8> {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = Vec::with_capacity(34 + padding_len as usize);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.resize(34 + padding_len as usize, 0u8);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_header_digest_and_padding() {
        let hdr = build_auth_header("glados-secret", 16);
        assert_eq!(hdr.len(), 50);
        let expected = Sha256::digest(b"glados-secret");
        assert_eq!(&hdr[0..32], expected.as_slice());
        assert_eq!(u16::from_be_bytes([hdr[32], hdr[33]]), 16);
    }

    #[test]
    fn test_target_addr_roundtrip() {
        let cases = [
            TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 443),
            TargetAddr::V6(Ipv6Addr::LOCALHOST, 8443),
            TargetAddr::Domain("www.youtube.com".to_string(), 443),
            TargetAddr::Domain(UOT_MAGIC_HOST.to_string(), 0),
        ];
        for c in cases {
            let mut buf = Vec::new();
            c.encode(&mut buf).unwrap();
            let (decoded, consumed) = TargetAddr::decode(&buf).unwrap();
            assert_eq!(consumed, buf.len());
            assert_eq!(decoded, c);
        }
    }

    #[test]
    fn test_frame_roundtrip_all_variants() {
        let frames = [
            AnyTlsFrame::Waste(vec![0xAA; 8]),
            AnyTlsFrame::Syn { sid: 1 },
            AnyTlsFrame::Psh {
                sid: 1,
                data: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            },
            AnyTlsFrame::Fin { sid: 1 },
            AnyTlsFrame::Settings("v=2\nclient=dsvpn\n".to_string()),
            AnyTlsFrame::Alert("quota".to_string()),
            AnyTlsFrame::UpdatePaddingScheme(vec![1, 2, 3]),
            AnyTlsFrame::SynAck {
                sid: 1,
                error: None,
            },
            AnyTlsFrame::SynAck {
                sid: 2,
                error: Some("dial failed".to_string()),
            },
            AnyTlsFrame::HeartRequest { sid: 9 },
            AnyTlsFrame::HeartResponse { sid: 9 },
            AnyTlsFrame::ServerSettings("idle=30".to_string()),
        ];

        let mut wire = Vec::new();
        for f in &frames {
            f.encode(&mut wire).unwrap();
        }

        let mut offset = 0usize;
        for expected in &frames {
            let (decoded, n) = AnyTlsFrame::decode(&wire[offset..]).unwrap().unwrap();
            assert_eq!(&decoded, expected);
            offset += n;
        }
        assert_eq!(offset, wire.len());
        assert_eq!(AnyTlsFrame::decode(&wire[..1]).unwrap(), None);
    }
}
