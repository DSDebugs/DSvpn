pub mod pool;
pub mod proto;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub udp: bool,
    pub idle_session_check_interval_secs: u16,
    pub idle_session_timeout_secs: u16,
    pub min_idle_session: u16,
}

impl Default for AnyTlsConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            password: String::new(),
            sni: String::new(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            insecure: false,
            udp: true,
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 30,
            min_idle_session: 0,
        }
    }
}
