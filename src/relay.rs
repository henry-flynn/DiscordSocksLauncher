use crate::windivert::{WinDivertAddress, WinDivertApi};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::HANDLE;

#[derive(Clone, Copy)]
pub struct TcpNatEntry {
    pub orig_dst_ip_net: u32,
    pub orig_dst_port: u16,
    pub orig_if_idx: u32,
    pub orig_sub_if_idx: u32,
}

struct UdpSessionHandle {
    tx: mpsc::Sender<(u32, u16, Vec<u8>)>,
    last_active: Arc<RwLock<Instant>>,
    closed: Arc<AtomicBool>,
}

pub struct Socks5Relay {
    proxy_addr: Arc<RwLock<SocketAddrV4>>,
    tcp_nat: RwLock<HashMap<u16, TcpNatEntry>>,
    udp_sessions: RwLock<HashMap<u16, UdpSessionHandle>>,
    net_handle: AtomicUsize,
    wd: Arc<WinDivertApi>,
    rt: tokio::runtime::Runtime,
    pub local_tcp_port: u16,
    pub active_tcp: AtomicU32,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

impl Socks5Relay {
    pub fn new(proxy_addr: Arc<RwLock<SocketAddrV4>>, wd: Arc<WinDivertApi>) -> Result<Arc<Self>, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("初始化 Tokio 运行时失败: {e}"))?;

        let std_listener = std::net::TcpListener::bind("0.0.0.0:0")
            .map_err(|e| format!("绑定本地 TCP NAT 端口失败: {e}"))?;
        std_listener.set_nonblocking(true).ok();
        let local_tcp_port = std_listener.local_addr().map_err(|e| e.to_string())?.port();

        let relay = Arc::new(Self {
            proxy_addr,
            tcp_nat: RwLock::new(HashMap::with_capacity(64)),
            udp_sessions: RwLock::new(HashMap::with_capacity(32)),
            net_handle: AtomicUsize::new(0),
            wd,
            rt,
            local_tcp_port,
            active_tcp: AtomicU32::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        });

        let relay_accept = relay.clone();
        relay.rt.spawn(async move {
            if let Ok(listener) = TcpListener::from_std(std_listener) {
                while let Ok((stream, _)) = listener.accept().await {
                    let r = relay_accept.clone();
                    tokio::spawn(async move {
                        r.handle_tcp_client(stream).await;
                    });
                }
            }
        });

        let relay_gc = relay.clone();
        relay.rt.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                relay_gc.cleanup_idle_udp();
            }
        });

        Ok(relay)
    }

    pub fn attach_net_handle(&self, handle: HANDLE) {
        self.net_handle.store(handle as usize, Ordering::Release);
    }

    pub fn current_proxy(&self) -> SocketAddrV4 {
        *self.proxy_addr.read().unwrap()
    }

    pub fn reset_udp_sessions(&self) {
        let mut map = self.udp_sessions.write().unwrap();
        for (_, sess) in map.drain() {
            sess.closed.store(true, Ordering::Release);
        }
    }

    pub fn active_udp_count(&self) -> u32 {
        self.udp_sessions.read().unwrap().len() as u32
    }

    pub fn register_tcp_nat(&self, client_port: u16, entry: TcpNatEntry) {
        self.tcp_nat.write().unwrap().insert(client_port, entry);
    }

    pub fn get_tcp_nat(&self, client_port: u16) -> Option<TcpNatEntry> {
        self.tcp_nat.read().unwrap().get(&client_port).copied()
    }

    pub fn remove_tcp_nat(&self, client_port: u16) {
        self.tcp_nat.write().unwrap().remove(&client_port);
    }

    pub fn remove_udp_session(&self, client_port: u16) {
        if let Some(sess) = self.udp_sessions.write().unwrap().remove(&client_port) {
            sess.closed.store(true, Ordering::Release);
        }
    }

    fn cleanup_idle_udp(&self) {
        let now = Instant::now();
        let mut map = self.udp_sessions.write().unwrap();
        map.retain(|_, sess| {
            let expired = sess.closed.load(Ordering::Acquire)
                || now.duration_since(*sess.last_active.read().unwrap()) > Duration::from_secs(120);
            if expired {
                sess.closed.store(true, Ordering::Release);
            }
            !expired
        });
    }

    async fn handle_tcp_client(self: Arc<Self>, mut local: TcpStream) {
        self.active_tcp.fetch_add(1, Ordering::Relaxed);
        let _guard = ActiveTcpGuard(&self.active_tcp);

        let _ = local.set_nodelay(true);
        let client_port = match local.peer_addr() {
            Ok(addr) => addr.port(),
            Err(_) => return,
        };

        let target = match self.get_tcp_nat(client_port) {
            Some(t) => t,
            None => return,
        };

        let proxy = self.current_proxy();
        let mut socks = match TcpStream::connect(proxy).await {
            Ok(s) => s,
            Err(_) => return,
        };
        let _ = socks.set_nodelay(true);

        if socks.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
            return;
        }
        let mut auth = [0u8; 2];
        if socks.read_exact(&mut auth).await.is_err() || auth[1] != 0x00 {
            return;
        }

        let mut req = [0u8; 10];
        req[0] = 0x05;
        req[1] = 0x01;
        req[2] = 0x00;
        req[3] = 0x01;
        req[4..8].copy_from_slice(&target.orig_dst_ip_net.to_ne_bytes());
        req[8..10].copy_from_slice(&target.orig_dst_port.to_be_bytes());
        if socks.write_all(&req).await.is_err() {
            return;
        }

        let mut resp = [0u8; 10];
        if socks.read_exact(&mut resp).await.is_err() || resp[1] != 0x00 {
            return;
        }

        if let Ok((tx, rx)) = tokio::io::copy_bidirectional(&mut local, &mut socks).await {
            self.tx_bytes.fetch_add(tx, Ordering::Relaxed);
            self.rx_bytes.fetch_add(rx, Ordering::Relaxed);
        }
    }

    pub fn forward_udp(
        self: &Arc<Self>,
        src_port: u16,
        src_ip_net: u32,
        dst_ip_net: u32,
        dst_port: u16,
        payload: &[u8],
        if_idx: u32,
        sub_if_idx: u32,
    ) {
        let tx = {
            let map = self.udp_sessions.read().unwrap();
            if let Some(s) = map.get(&src_port) {
                if !s.closed.load(Ordering::Acquire) {
                    Some(s.tx.clone())
                } else {
                    None
                }
            } else {
                None
            }
        };

        let tx = match tx {
            Some(t) => t,
            None => {
                let mut map = self.udp_sessions.write().unwrap();
                if let Some(s) = map.get(&src_port).filter(|s| !s.closed.load(Ordering::Acquire)) {
                    s.tx.clone()
                } else {
                    let (tx, rx) = mpsc::channel::<(u32, u16, Vec<u8>)>(64);
                    let last_active = Arc::new(RwLock::new(Instant::now()));
                    let closed = Arc::new(AtomicBool::new(false));
                    map.insert(
                        src_port,
                        UdpSessionHandle {
                            tx: tx.clone(),
                            last_active: last_active.clone(),
                            closed: closed.clone(),
                        },
                    );

                    let relay_clone = self.clone();
                    self.rt.spawn(async move {
                        relay_clone
                            .run_udp_session(src_port, src_ip_net, if_idx, sub_if_idx, rx, last_active, closed)
                            .await;
                    });
                    tx
                }
            }
        };

        let _ = tx.try_send((dst_ip_net, dst_port, payload.to_vec()));
    }

    async fn run_udp_session(
        self: Arc<Self>,
        client_port: u16,
        client_ip_net: u32,
        if_idx: u32,
        sub_if_idx: u32,
        mut rx: mpsc::Receiver<(u32, u16, Vec<u8>)>,
        last_active: Arc<RwLock<Instant>>,
        closed: Arc<AtomicBool>,
    ) {
        let proxy = self.current_proxy();
        let mut ctrl = match TcpStream::connect(proxy).await {
            Ok(s) => s,
            Err(_) => {
                closed.store(true, Ordering::Release);
                return;
            }
        };
        let _ = ctrl.set_nodelay(true);

        if ctrl.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
            closed.store(true, Ordering::Release);
            return;
        }
        let mut auth = [0u8; 2];
        if ctrl.read_exact(&mut auth).await.is_err() || auth[1] != 0x00 {
            closed.store(true, Ordering::Release);
            return;
        }

        let req = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        if ctrl.write_all(&req).await.is_err() {
            closed.store(true, Ordering::Release);
            return;
        }
        let mut resp = [0u8; 10];
        if ctrl.read_exact(&mut resp).await.is_err() || resp[1] != 0x00 {
            closed.store(true, Ordering::Release);
            return;
        }

        let mut relay_ip = Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7]);
        if relay_ip.is_unspecified() {
            relay_ip = *proxy.ip();
        }
        let relay_port = u16::from_be_bytes([resp[8], resp[9]]);
        let relay_endpoint = SocketAddrV4::new(relay_ip, relay_port);

        let udp = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(u) => u,
            Err(_) => {
                closed.store(true, Ordering::Release);
                return;
            }
        };

        let last_dns_ip = AtomicU32::new(0);
        let mut recv_buf = vec![0u8; 4096];
        let mut ctrl_buf = [0u8; 1];

        loop {
            if closed.load(Ordering::Acquire) {
                break;
            }

            tokio::select! {
                Some((mut dst_ip_net, dst_port, payload)) = rx.recv() => {
                    *last_active.write().unwrap() = Instant::now();
                    if dst_port == 53 {
                        last_dns_ip.store(dst_ip_net, Ordering::Release);
                        dst_ip_net = 0x01010101; // 透明转向 Cloudflare 1.1.1.1 走代理防污染
                    }
                    let mut pkt = Vec::with_capacity(10 + payload.len());
                    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                    pkt.extend_from_slice(&dst_ip_net.to_ne_bytes());
                    pkt.extend_from_slice(&dst_port.to_be_bytes());
                    pkt.extend_from_slice(&payload);

                    if udp.send_to(&pkt, relay_endpoint).await.is_ok() {
                        self.tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                }
                Ok((n, _)) = udp.recv_from(&mut recv_buf) => {
                    if n < 10 || recv_buf[2] != 0x00 || recv_buf[3] != 0x01 {
                        continue;
                    }
                    *last_active.write().unwrap() = Instant::now();
                    let mut remote_ip_net = u32::from_ne_bytes(recv_buf[4..8].try_into().unwrap());
                    let remote_port = u16::from_be_bytes([recv_buf[8], recv_buf[9]]);
                    if remote_port == 53 {
                        let saved = last_dns_ip.load(Ordering::Acquire);
                        if saved != 0 {
                            remote_ip_net = saved;
                        }
                    }
                    let payload = &recv_buf[10..n];
                    self.inject_inbound_udp(remote_ip_net, remote_port, client_ip_net, client_port, payload, if_idx, sub_if_idx);
                    self.rx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
                res = ctrl.read(&mut ctrl_buf) => {
                    if matches!(res, Ok(0) | Err(_)) {
                        break;
                    }
                }
            }
        }

        closed.store(true, Ordering::Release);
    }

    fn inject_inbound_udp(
        &self,
        src_ip_net: u32,
        src_port: u16,
        dst_ip_net: u32,
        dst_port: u16,
        payload: &[u8],
        if_idx: u32,
        sub_if_idx: u32,
    ) {
        let handle = self.net_handle.load(Ordering::Acquire) as HANDLE;
        if handle.is_null() {
            return;
        }

        let udp_len = (8 + payload.len()) as u16;
        let total_len = (20 + udp_len as usize) as u16;
        let mut raw = vec![0u8; total_len as usize];

        raw[0] = 0x45;
        raw[2..4].copy_from_slice(&total_len.to_be_bytes());
        raw[8] = 64;
        raw[9] = 17;
        raw[12..16].copy_from_slice(&src_ip_net.to_ne_bytes());
        raw[16..20].copy_from_slice(&dst_ip_net.to_ne_bytes());

        raw[20..22].copy_from_slice(&src_port.to_be_bytes());
        raw[22..24].copy_from_slice(&dst_port.to_be_bytes());
        raw[24..26].copy_from_slice(&udp_len.to_be_bytes());
        raw[28..].copy_from_slice(payload);

        let mut addr = WinDivertAddress::default();
        addr.set_if_idx(if_idx);
        addr.set_sub_if_idx(sub_if_idx);
        addr.set_outbound(false);
        addr.set_impostor(true);

        self.wd.calc_checksums(&mut raw, &mut addr);
        self.wd.send(handle, &raw, &addr);
    }
}

struct ActiveTcpGuard<'a>(&'a AtomicU32);
impl Drop for ActiveTcpGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}