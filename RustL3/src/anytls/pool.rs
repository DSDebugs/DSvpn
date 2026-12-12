use std::collections::VecDeque;
use socket2::{Domain, Protocol, Socket, Type};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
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
    if_index: AtomicU32,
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
            if_index: AtomicU32::new(0),
            metrics: Arc::new(AnyTlsPoolMetrics::default()),
        }
    }

    pub fn set_if_index(&self, idx: u32) {
        self.if_index.store(idx, Ordering::Relaxed);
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
        let cur_if = self.if_index.load(Ordering::Relaxed);
        let tcp = connect_bound_tcp_host(&self.config.server, self.config.port, cur_if)
            .await
            .map_err(|e| {
                self.handle_io_error(&e);
                self.metrics
                    .handshake_failures
                    .fetch_add(1, Ordering::Relaxed);
                format!("anytls tcp connect failed: {e}")
            })?;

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

fn bind_anytls_socket_if(sock: &Socket, is_v6: bool, if_index: u32) {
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

async fn connect_bound_tcp_host(server: &str, port: u16, if_index: u32) -> std::io::Result<TcpStream> {
    let addrs = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((server, port)),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "anytls dns lookup timeout"))??;

    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        let is_v6 = addr.is_ipv6();
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let Ok(sock) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) else {
            continue;
        };
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_nodelay(true);
        bind_anytls_socket_if(&sock, is_v6, if_index);
        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        }
        let std_tcp: std::net::TcpStream = sock.into();
        let Ok(stream) = TcpStream::from_std(std_tcp) else {
            continue;
        };
        match tokio::time::timeout(Duration::from_secs(6), stream.writable()).await {
            Ok(Ok(())) => {
                if let Ok(Some(err)) = stream.take_error() {
                    last_err = Some(err);
                    continue;
                }
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = Some(e);
            }
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "anytls tcp connect timeout",
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "anytls no reachable address")
    }))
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

    pub async fn relay_bidirectional<S>(
        mut self,
        client_stream: S,
        target: &TargetAddr,
    ) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let sid = self.open_stream(target).await?;
        let session = self
            .session
            .take()
            .ok_or_else(|| "session already consumed".to_string())?;
        let next_sid = session.next_sid;
        let generation = session.generation;
        let (mut tls_rd, mut tls_wr) = tokio::io::split(session.stream);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_stream);
        let pool = self.pool;

        let uplink = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = cli_rd
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("client read failed: {e}"))?;
                if n == 0 {
                    let mut fin = Vec::with_capacity(5);
                    AnyTlsFrame::Fin { sid }.encode(&mut fin)?;
                    tls_wr.write_all(&fin).await.map_err(|e| {
                        pool.handle_io_error(&e);
                        format!("anytls fin write failed: {e}")
                    })?;
                    let _ = tls_wr.flush().await;
                    break;
                }
                let mut wire = Vec::with_capacity(7 + n);
                AnyTlsFrame::Psh {
                    sid,
                    data: buf[..n].to_vec(),
                }
                .encode(&mut wire)?;
                tls_wr.write_all(&wire).await.map_err(|e| {
                    pool.handle_io_error(&e);
                    format!("anytls data write failed: {e}")
                })?;
                tls_wr.flush().await.map_err(|e| {
                    pool.handle_io_error(&e);
                    format!("anytls data flush failed: {e}")
                })?;
            }
            Ok::<(), String>(())
        };

        let downlink = async {
            let mut acc = Vec::with_capacity(32768);
            let mut tmp = vec![0u8; 16384];
            loop {
                let n = tokio::time::timeout(Duration::from_secs(120), tls_rd.read(&mut tmp))
                    .await
                    .map_err(|_| "anytls stream idle timeout".to_string())?
                    .map_err(|e| {
                        pool.handle_io_error(&e);
                        format!("anytls read failed: {e}")
                    })?;
                if n == 0 {
                    let _ = cli_wr.shutdown().await;
                    return Ok::<bool, String>(false);
                }
                acc.extend_from_slice(&tmp[..n]);
                while let Some((frame, consumed)) = AnyTlsFrame::decode(&acc)? {
                    acc.drain(..consumed);
                    match frame {
                        AnyTlsFrame::Psh { sid: fsid, data } if fsid == sid => {
                            if !data.is_empty() {
                                cli_wr
                                    .write_all(&data)
                                    .await
                                    .map_err(|e| format!("client write failed: {e}"))?;
                            }
                        }
                        AnyTlsFrame::SynAck {
                            sid: fsid,
                            error: Some(err),
                        } if fsid == sid => {
                            let _ = cli_wr.shutdown().await;
                            return Err(format!("anytls synack error: {err}"));
                        }
                        AnyTlsFrame::Fin { sid: fsid } if fsid == sid => {
                            let _ = cli_wr.shutdown().await;
                            return Ok(acc.is_empty());
                        }
                        _ => {}
                    }
                }
            }
        };

        let can_recycle = {
            tokio::pin!(uplink);
            tokio::pin!(downlink);
            tokio::select! {
                down_res = &mut downlink => {
                    down_res?
                }
                up_res = &mut uplink => {
                    up_res?;
                    match tokio::time::timeout(Duration::from_secs(15), &mut downlink).await {
                        Ok(down_res) => down_res?,
                        Err(_) => false,
                    }
                }
            }
        };
        if can_recycle {
            let reunited = tls_rd.unsplit(tls_wr);
            pool.release_session(PooledSession {
                stream: reunited,
                next_sid,
                last_used: Instant::now(),
                generation,
            });
        }
        Ok(())
    }

    pub async fn exchange_tcp_dns(
        mut self,
        dns_server: std::net::SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        let target = match dns_server {
            std::net::SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
            std::net::SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
        };
        let sid = self.open_stream(&target).await?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        self.send_data(sid, &framed).await?;
        if let Some(s) = self.session.as_mut() {
            s.stream.flush().await.map_err(|e| {
                self.pool.handle_io_error(&e);
                format!("anytls dns flush failed: {e}")
            })?;
        }

        let mut acc = Vec::with_capacity(4096);
        let mut dns_payload_acc = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        loop {
            let n = tokio::time::timeout_at(deadline, self.read_raw(&mut tmp))
                .await
                .map_err(|_| "anytls dns timeout".to_string())??;
            if n == 0 {
                return Err("anytls dns eof".to_string());
            }
            acc.extend_from_slice(&tmp[..n]);
            while let Some((frame, consumed)) = AnyTlsFrame::decode(&acc)? {
                acc.drain(..consumed);
                match frame {
                    AnyTlsFrame::Psh { sid: fsid, data } if fsid == sid => {
                        dns_payload_acc.extend_from_slice(&data);
                        if dns_payload_acc.len() >= 2 {
                            let msg_len = u16::from_be_bytes([dns_payload_acc[0], dns_payload_acc[1]]) as usize;
                            if dns_payload_acc.len() >= 2 + msg_len {
                                let resp = dns_payload_acc[2..2 + msg_len].to_vec();
                                self.close_stream(sid).await;
                                if acc.is_empty() {
                                    self.recycle();
                                }
                                return Ok(resp);
                            }
                        }
                    }
                    AnyTlsFrame::SynAck {
                        sid: fsid,
                        error: Some(err),
                    } if fsid == sid => {
                        return Err(format!("anytls dns synack error: {err}"));
                    }
                    AnyTlsFrame::Fin { sid: fsid } if fsid == sid => {
                        if dns_payload_acc.len() >= 2 {
                            let msg_len = u16::from_be_bytes([dns_payload_acc[0], dns_payload_acc[1]]) as usize;
                            if dns_payload_acc.len() >= 2 + msg_len {
                                return Ok(dns_payload_acc[2..2 + msg_len].to_vec());
                            }
                        }
                        return Err("anytls dns truncated before fin".to_string());
                    }
                    _ => {}
                }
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
