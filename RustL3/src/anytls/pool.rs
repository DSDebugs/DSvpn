use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::anytls::proto::{build_auth_header, AnyTlsFrame, TargetAddr};
use crate::anytls::AnyTlsConfig;
use crate::anytls_probe::build_rustls_config;

#[derive(Default, Debug)]
pub struct AnyTlsPoolMetrics {
    pub handshakes_total: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub last_handshake_ms: AtomicU64,
    pub pool_hits: AtomicU64,
    pub invalidations: AtomicU64,
    pub eaddrnotavail_resets: AtomicU64,
}

struct PooledSession {
    stream: TlsStream<TcpStream>,
    next_sid: u32,
    last_used: Instant,
    generation: u64,
}

pub struct AnyTlsSessionPool {
    config: AnyTlsConfig,
    connector: TlsConnector,
    idle: Mutex<VecDeque<PooledSession>>,
    generation: AtomicU64,
    pub metrics: Arc<AnyTlsPoolMetrics>,
}

impl AnyTlsSessionPool {
    pub fn new(config: AnyTlsConfig) -> Self {
        let alpn_refs: Vec<&str> = config.alpn.iter().map(String::as_str).collect();
        let tls_cfg = build_rustls_config(config.insecure, &alpn_refs);
        Self {
            config,
            connector: TlsConnector::from(tls_cfg),
            idle: Mutex::new(VecDeque::with_capacity(4)),
            generation: AtomicU64::new(1),
            metrics: Arc::new(AnyTlsPoolMetrics::default()),
        }
    }

    pub fn config(&self) -> &AnyTlsConfig {
        &self.config
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Invalidates all idle sessions immediately (e.g. Wi-Fi <-> 5G handoff or EADDRNOTAVAIL).
    pub fn invalidate_all(&self, is_eaddrnotavail: bool) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.metrics.invalidations.fetch_add(1, Ordering::Relaxed);
        if is_eaddrnotavail {
            self.metrics
                .eaddrnotavail_resets
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut q) = self.idle.lock() {
            q.clear();
        }
    }

    /// Handles a socket I/O error on an AnyTLS connection.
    /// Per 4.0 Wi-Fi/5G field lessons, `EADDRNOTAVAIL` (os error 49) triggers immediate 1-error invalidation.
    pub fn handle_io_error(&self, err: &std::io::Error) {
        let is_49 = err.raw_os_error() == Some(libc::EADDRNOTAVAIL);
        if is_49 || err.raw_os_error() == Some(libc::ENOBUFS) {
            self.invalidate_all(is_49);
        }
    }

    pub fn prune_expired(&self, now: Instant) -> usize {
        let timeout = Duration::from_secs(self.config.idle_session_timeout_secs.max(1) as u64);
        let cur_gen = self.generation.load(Ordering::Acquire);
        let mut removed = 0usize;
        if let Ok(mut q) = self.idle.lock() {
            let before = q.len();
            q.retain(|s| s.generation == cur_gen && now.duration_since(s.last_used) < timeout);
            removed = before.saturating_sub(q.len());
        }
        removed
    }

    async fn dial_authenticated_session(&self) -> Result<PooledSession, String> {
        let started = Instant::now();
        let cur_gen = self.generation.load(Ordering::Acquire);
        let addr = format!("{}:{}", self.config.server, self.config.port);

        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| {
                self.handle_io_error(&e);
                self.metrics
                    .handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                format!("anytls tcp connect failed: {e}")
            })?;
        let _ = tcp.set_nodelay(true);

        let sni_host = if self.config.sni.is_empty() {
            self.config.server.clone()
        } else {
            self.config.sni.clone()
        };
        let server_name = rustls::pki_types::ServerName::try_from(sni_host)
            .map_err(|_| "invalid anytls sni".to_string())?;

        let mut tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| {
                self.metrics
                    .handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                format!("anytls tls handshake failed: {e}")
            })?;

        let mut init_bytes = build_auth_header(&self.config.password, 16);
        AnyTlsFrame::Settings("v=2\n".to_string()).encode(&mut init_bytes)?;
        tls.write_all(&init_bytes).await.map_err(|e| {
            self.handle_io_error(&e);
            format!("anytls auth write failed: {e}")
        })?;
        tls.flush().await.map_err(|e| {
            self.handle_io_error(&e);
            format!("anytls auth flush failed: {e}")
        })?;

        let elapsed = started.elapsed().as_millis() as u64;
        self.metrics
            .handshakes_total
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .last_handshake_ms
            .store(elapsed, Ordering::Relaxed);

        Ok(PooledSession {
            stream: tls,
            next_sid: 1,
            last_used: Instant::now(),
            generation: cur_gen,
        })
    }

    pub async fn acquire_session(&self) -> Result<AnyTlsStreamHandle<'_>, String> {
        self.prune_expired(Instant::now());
        let cur_gen = self.generation.load(Ordering::Acquire);
        let popped = self
            .idle
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .filter(|s| s.generation == cur_gen);

        let session = match popped {
            Some(s) => {
                self.metrics.pool_hits.fetch_add(1, Ordering::Relaxed);
                s
            }
            None => self.dial_authenticated_session().await?,
        };
        Ok(AnyTlsStreamHandle {
            pool: self,
            session: Some(session),
        })
    }

    fn release_session(&self, mut session: PooledSession) {
        let cur_gen = self.generation.load(Ordering::Acquire);
        if session.generation != cur_gen {
            return;
        }
        session.last_used = Instant::now();
        if let Ok(mut q) = self.idle.lock() {
            if q.len() < 4 {
                q.push_back(session);
            }
        }
    }
}

pub struct AnyTlsStreamHandle<'a> {
    pool: &'a AnyTlsSessionPool,
    session: Option<PooledSession>,
}

impl<'a> AnyTlsStreamHandle<'a> {
    /// Opens a logical stream inside the AnyTLS TLS session and returns its `sid`.
    pub async fn open_stream(&mut self, target: &TargetAddr) -> Result<u32, String> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| "session already consumed".to_string())?;
        let sid = s.next_sid;
        s.next_sid = s.next_sid.wrapping_add(1).max(1);

        let mut target_buf = Vec::with_capacity(64);
        target.encode(&mut target_buf)?;

        let mut wire = Vec::with_capacity(16 + target_buf.len());
        AnyTlsFrame::Syn { sid }.encode(&mut wire)?;
        AnyTlsFrame::Psh {
            sid,
            data: target_buf,
        }
        .encode(&mut wire)?;

        s.stream.write_all(&wire).await.map_err(|e| {
            self.pool.handle_io_error(&e);
            format!("anytls open_stream write failed: {e}")
        })?;
        s.stream.flush().await.map_err(|e| {
            self.pool.handle_io_error(&e);
            format!("anytls open_stream flush failed: {e}")
        })?;
        Ok(sid)
    }

    pub async fn send_data(&mut self, sid: u32, data: &[u8]) -> Result<(), String> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| "session already consumed".to_string())?;
        let mut wire = Vec::with_capacity(7 + data.len());
        AnyTlsFrame::Psh {
            sid,
            data: data.to_vec(),
        }
        .encode(&mut wire)?;
        s.stream.write_all(&wire).await.map_err(|e| {
            self.pool.handle_io_error(&e);
            format!("anytls send_data failed: {e}")
        })
    }

    pub async fn read_raw(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        let s = self
            .session
            .as_mut()
            .ok_or_else(|| "session already consumed".to_string())?;
        s.stream.read(buf).await.map_err(|e| {
            self.pool.handle_io_error(&e);
            format!("anytls read failed: {e}")
        })
    }

    pub async fn close_stream(&mut self, sid: u32) {
        if let Some(s) = self.session.as_mut() {
            let mut wire = Vec::with_capacity(5);
            let fin_frame = AnyTlsFrame::Fin { sid };
            if fin_frame.encode(&mut wire).is_ok() {
                let _ = s.stream.write_all(&wire).await;
            }
        }
    }

    pub fn recycle(mut self) {
        if let Some(s) = self.session.take() {
            self.pool.release_session(s);
        }
    }

    pub fn discard(mut self) {
        self.session = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_eaddrnotavail_immediate_invalidation() {
        let cfg = AnyTlsConfig {
            server: "example.com".to_string(),
            port: 2577,
            password: "secret".to_string(),
            sni: "152734.default.cloudflare.systems".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            insecure: true,
            udp: true,
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 30,
            min_idle_session: 0,
        };
        let pool = AnyTlsSessionPool::new(cfg);
        let before = pool.generation.load(Ordering::Acquire);
        let err = std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        pool.handle_io_error(&err);
        let after = pool.generation.load(Ordering::Acquire);
        assert_eq!(after, before + 1);
        assert_eq!(pool.metrics.invalidations.load(Ordering::Relaxed), 1);
        assert_eq!(pool.metrics.eaddrnotavail_resets.load(Ordering::Relaxed), 1);
    }
}
