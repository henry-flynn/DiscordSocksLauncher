use crate::relay::{Socks5Relay, TcpNatEntry};
use crate::windivert::{
    WinDivertAddress, WinDivertApi, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED,
    WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_FLOW, WINDIVERT_LAYER_NETWORK,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    CREATE_NEW_PROCESS_GROUP, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, STARTUPINFOW,
};

pub struct ProxyEngine {
    wd: Arc<WinDivertApi>,
    pub relay: Arc<Socks5Relay>,
    discord_dir_lower: String,
    discord_exe_path: PathBuf,
    pid_cache: RwLock<HashMap<u32, bool>>,
    port_owner_cache: RwLock<HashMap<u32, bool>>,
    flow_handle: AtomicUsize,
    net_handle: AtomicUsize,
    pub running: AtomicBool,
}

impl ProxyEngine {
    pub fn new(exe_dir: &Path, proxy_addr: Arc<RwLock<SocketAddrV4>>) -> Result<Arc<Self>, String> {
        let dll_path = exe_dir.join("WinDivert.dll");
        let wd = Arc::new(WinDivertApi::load(&dll_path)?);
        let relay = Socks5Relay::new(proxy_addr, wd.clone())?;

        let local_app_data = std::env::var("LOCALAPPDATA")
            .unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".to_string());
        let mut discord_dir = PathBuf::from(local_app_data);
        discord_dir.push("Discord");

        let mut dir_str = discord_dir.to_string_lossy().to_lowercase();
        if !dir_str.ends_with('\\') {
            dir_str.push('\\');
        }
        let discord_exe_path = discord_dir.join("Discord.exe");

        Ok(Arc::new(Self {
            wd,
            relay,
            discord_dir_lower: dir_str,
            discord_exe_path,
            pid_cache: RwLock::new(HashMap::with_capacity(128)),
            port_owner_cache: RwLock::new(HashMap::with_capacity(256)),
            flow_handle: AtomicUsize::new(0),
            net_handle: AtomicUsize::new(0),
            running: AtomicBool::new(false),
        }))
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        if self.running.load(Ordering::Acquire) {
            return Ok(());
        }

        let flow_h = self
            .wd
            .open(
                "tcp or udp",
                WINDIVERT_LAYER_FLOW,
                0,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
            .map_err(|e| format!("打开 WinDivert FLOW 层失败，错误码: {e}"))?;

        let net_filter = format!(
            "outbound and ((ip and tcp and tcp.SrcPort == {}) or (!loopback and ((ip and (tcp or udp) and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)) or (ipv6 and (tcp or udp)))))",
            self.relay.local_tcp_port
        );

        let net_h = match self.wd.open(&net_filter, WINDIVERT_LAYER_NETWORK, 0, 0) {
            Ok(h) => h,
            Err(e) => {
                self.wd.close(flow_h);
                return Err(format!("打开 WinDivert NETWORK 层失败，错误码: {e}"));
            }
        };

        self.flow_handle.store(flow_h as usize, Ordering::Release);
        self.net_handle.store(net_h as usize, Ordering::Release);
        self.relay.attach_net_handle(net_h);
        self.running.store(true, Ordering::Release);

        let flow_h_raw = flow_h as usize;
        let eng_flow = self.clone();
        thread::Builder::new()
            .name("wd-flow".into())
            .spawn(move || eng_flow.flow_loop(flow_h_raw as HANDLE))
            .ok();

        let net_h_raw = net_h as usize;
        let eng_net = self.clone();
        thread::Builder::new()
            .name("wd-net".into())
            .spawn(move || eng_net.net_loop(net_h_raw as HANDLE))
            .ok();

        Ok(())
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        let fh = self.flow_handle.swap(0, Ordering::AcqRel) as HANDLE;
        let nh = self.net_handle.swap(0, Ordering::AcqRel) as HANDLE;
        self.wd.close(fh);
        self.wd.close(nh);
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("sc.exe")
            .args(["stop", "WinDivert"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    pub fn terminate_discord(&self) {
        let mut pids = [0u32; 1024];
        let mut bytes_needed = 0u32;
        let ok = unsafe {
            K32EnumProcesses(
                pids.as_mut_ptr(),
                (pids.len() * std::mem::size_of::<u32>()) as u32,
                &mut bytes_needed,
            )
        };
        if ok == 0 {
            return;
        }
        let count = (bytes_needed as usize / std::mem::size_of::<u32>()).min(pids.len());
        for &pid in &pids[..count] {
            if pid <= 4 {
                continue;
            }
            if self.is_discord_pid(pid) {
                let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
                if !h.is_null() {
                    unsafe {
                        TerminateProcess(h, 0);
                        CloseHandle(h);
                    }
                }
            }
        }
        self.pid_cache.write().unwrap().clear();
    }

    pub fn launch_discord(&self) {
        let Ok(local_app) = std::env::var("LOCALAPPDATA") else {
            return;
        };
        let discord_root = std::path::PathBuf::from(local_app).join("Discord");
        let update_exe = discord_root.join("Update.exe");

        let (cmd_line, work_dir) = if update_exe.exists() {
            (
                format!(
                    "\"{}\" --processStart Discord.exe --process-start-args \"--start-minimized\"",
                    update_exe.display()
                ),
                discord_root,
            )
        } else if let Some(latest_exe) = Self::find_latest_discord_exe(&discord_root) {
            let dir = latest_exe.parent().unwrap_or(&discord_root).to_path_buf();
            (format!("\"{}\" --start-minimized", latest_exe.display()), dir)
        } else {
            return;
        };

        let mut cmd_wide: Vec<u16> = cmd_line.encode_utf16().chain(Some(0)).collect();
        let dir_wide: Vec<u16> = work_dir.to_string_lossy().encode_utf16().chain(Some(0)).collect();

        unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

            let ok = CreateProcessW(
                ptr::null(),
                cmd_wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_NEW_PROCESS_GROUP,
                ptr::null(),
                dir_wide.as_ptr(),
                &si,
                &mut pi,
            );
            if ok != 0 {
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
            }
        }
    }

    fn find_latest_discord_exe(discord_root: &std::path::Path) -> Option<std::path::PathBuf> {
        let mut apps: Vec<std::path::PathBuf> = std::fs::read_dir(discord_root)
            .ok()?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("app-"))
            })
            .collect();
        apps.sort();
        apps.pop().map(|d| d.join("Discord.exe")).filter(|p| p.exists())
    }

    pub fn is_proxy_process_running() -> bool {
        let mut pids = [0u32; 1024];
        let mut bytes_needed = 0u32;
        let ok = unsafe {
            K32EnumProcesses(
                pids.as_mut_ptr(),
                (pids.len() * std::mem::size_of::<u32>()) as u32,
                &mut bytes_needed,
            )
        };
        if ok == 0 {
            return false;
        }
        let count = (bytes_needed as usize / std::mem::size_of::<u32>()).min(pids.len());
        for &pid in &pids[..count] {
            if pid <= 4 {
                continue;
            }
            if let Some(path) = get_process_path_lower(pid) {
                if path.ends_with("\\v2rayn.exe")
                    || path.ends_with("\\xray.exe")
                    || path.ends_with("\\sing-box.exe")
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn count_active_discord_processes(&self) -> usize {
        let mut pids = [0u32; 1024];
        let mut bytes_needed = 0u32;
        let ok = unsafe {
            K32EnumProcesses(
                pids.as_mut_ptr(),
                (pids.len() * std::mem::size_of::<u32>()) as u32,
                &mut bytes_needed,
            )
        };
        if ok == 0 {
            return 0;
        }
        let count = (bytes_needed as usize / std::mem::size_of::<u32>()).min(pids.len());
        let mut alive = HashSet::with_capacity(count);
        let mut discord_count = 0usize;

        for &pid in &pids[..count] {
            if pid <= 4 {
                continue;
            }
            alive.insert(pid);
            if self.is_discord_pid(pid) {
                discord_count += 1;
            }
        }

        self.pid_cache.write().unwrap().retain(|k, _| alive.contains(k));
        discord_count
    }

    fn is_discord_pid(&self, pid: u32) -> bool {
        if pid <= 4 {
            return false;
        }
        if let Some(&cached) = self.pid_cache.read().unwrap().get(&pid) {
            return cached;
        }
        if let Some(path) = get_process_path_lower(pid) {
            let is_discord = path.starts_with(&self.discord_dir_lower);
            self.pid_cache.write().unwrap().insert(pid, is_discord);
            is_discord
        } else {
            false
        }
    }

    fn is_discord_port(&self, protocol: u8, local_port: u16, is_ipv6: bool) -> bool {
        let key = ((protocol as u32) << 16) | (local_port as u32);
        if let Some(&cached) = self.port_owner_cache.read().unwrap().get(&key) {
            return cached;
        }
        let pid = find_owner_pid(protocol, local_port, is_ipv6);
        if pid != 0 {
            let is_discord = self.is_discord_pid(pid);
            self.port_owner_cache.write().unwrap().insert(key, is_discord);
            is_discord
        } else {
            false
        }
    }

    fn flow_loop(&self, flow_h: HANDLE) {
        let mut addr = WinDivertAddress::default();
        while self.running.load(Ordering::Acquire) {
            if self.wd.recv(flow_h, None, &mut addr).is_none() {
                break;
            }
            let key = ((addr.protocol() as u32) << 16) | (addr.local_port() as u32);
            match addr.event() {
                WINDIVERT_EVENT_FLOW_ESTABLISHED => {
                    let is_d = self.is_discord_pid(addr.process_id());
                    self.port_owner_cache.write().unwrap().insert(key, is_d);
                }
                WINDIVERT_EVENT_FLOW_DELETED => {
                    if self.port_owner_cache.write().unwrap().remove(&key) == Some(true) {
                        if addr.protocol() == 17 {
                            self.relay.remove_udp_session(addr.local_port());
                        } else if addr.protocol() == 6 {
                            self.relay.remove_tcp_nat(addr.local_port());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn net_loop(&self, net_h: HANDLE) {
        let mut buf = vec![0u8; 65535];
        let mut addr = WinDivertAddress::default();

        while self.running.load(Ordering::Acquire) {
            let recv_len = match self.wd.recv(net_h, Some(&mut buf), &mut addr) {
                Some(n) => n as usize,
                None => break,
            };
            let pkt = &mut buf[..recv_len];

            // 1. 吞掉 Discord 的 IPv6 出站流量，迫使 WebRTC 与 Chromium 瞬间回退至 IPv4
            if addr.ipv6() {
                if addr.outbound() && !addr.loopback() && recv_len >= 48 {
                    let next_hdr = pkt[6];
                    if next_hdr == 6 || next_hdr == 17 {
                        let src_port6 = u16::from_be_bytes([pkt[40], pkt[41]]);
                        if self.is_discord_port(next_hdr, src_port6, true) {
                            continue;
                        }
                    }
                }
                self.wd.send(net_h, pkt, &addr);
                continue;
            }

            // 2. 处理 IPv4 流量
            let ip_hdr_len = ((pkt[0] & 0x0F) as usize) * 4;
            if recv_len < ip_hdr_len + 8 {
                self.wd.send(net_h, pkt, &addr);
                continue;
            }

            let protocol = pkt[9];
            let src_ip_net = u32::from_ne_bytes(pkt[12..16].try_into().unwrap());
            let dst_ip_net = u32::from_ne_bytes(pkt[16..20].try_into().unwrap());
            let src_port = u16::from_be_bytes([pkt[ip_hdr_len], pkt[ip_hdr_len + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ip_hdr_len + 2], pkt[ip_hdr_len + 3]]);

            // 2A. 还原本地 TCP NAT 响应包
            if protocol == 6 && addr.outbound() && src_port == self.relay.local_tcp_port {
                if let Some(orig) = self.relay.get_tcp_nat(dst_port) {
                    pkt[12..16].copy_from_slice(&orig.orig_dst_ip_net.to_ne_bytes());
                    pkt[ip_hdr_len..ip_hdr_len + 2].copy_from_slice(&orig.orig_dst_port.to_be_bytes());
                    addr.set_if_idx(orig.orig_if_idx);
                    addr.set_sub_if_idx(orig.orig_sub_if_idx);
                    addr.set_outbound(false);
                    addr.set_loopback(false);
                    addr.set_impostor(true);
                    self.wd.calc_checksums(pkt, &mut addr);
                    self.wd.send(net_h, pkt, &addr);
                }
                continue;
            }

            // 2B. 二次放行内网/回环流量
            if !addr.outbound() || addr.loopback() || is_private_or_loopback(dst_ip_net) {
                self.wd.send(net_h, pkt, &addr);
                continue;
            }

            // 2C. 命中 Discord 进程树端口 -> 接管转发
            if self.is_discord_port(protocol, src_port, false) {
                if protocol == 6 {
                    self.relay.register_tcp_nat(
                        src_port,
                        TcpNatEntry {
                            orig_dst_ip_net: dst_ip_net,
                            orig_dst_port: dst_port,
                            orig_if_idx: addr.if_idx(),
                            orig_sub_if_idx: addr.sub_if_idx(),
                        },
                    );
                    pkt[16..20].copy_from_slice(&src_ip_net.to_ne_bytes());
                    pkt[ip_hdr_len + 2..ip_hdr_len + 4]
                        .copy_from_slice(&self.relay.local_tcp_port.to_be_bytes());
                    addr.set_outbound(false);
                    addr.set_loopback(false);
                    addr.set_impostor(true);
                    self.wd.calc_checksums(pkt, &mut addr);
                    self.wd.send(net_h, pkt, &addr);
                    continue;
                } else if protocol == 17 {
                    let payload_offset = ip_hdr_len + 8;
                    if recv_len > payload_offset {
                        self.relay.forward_udp(
                            src_port,
                            src_ip_net,
                            dst_ip_net,
                            dst_port,
                            &pkt[payload_offset..recv_len],
                            addr.if_idx(),
                            addr.sub_if_idx(),
                        );
                    }
                    continue;
                }
            }

            self.wd.send(net_h, pkt, &addr);
        }
    }
}

#[inline]
fn is_private_or_loopback(ip_net_order: u32) -> bool {
    let b = ip_net_order.to_ne_bytes();
    b[0] == 127 || b[0] == 10 || (b[0] == 172 && (16..=31).contains(&b[1])) || (b[0] == 192 && b[1] == 168)
}

fn get_process_path_lower(pid: u32) -> Option<String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = [0u16; MAX_PATH as usize];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(h) };
    if ok != 0 && len > 0 {
        Some(String::from_utf16_lossy(&buf[..len as usize]).to_lowercase())
    } else {
        None
    }
}

fn find_owner_pid(protocol: u8, local_port: u16, is_ipv6: bool) -> u32 {
    let af = if is_ipv6 { 23u32 } else { 2u32 };
    let mut size = 0u32;

    if protocol == 6 {
        unsafe { GetExtendedTcpTable(ptr::null_mut(), &mut size, 0, af, 5, 0) };
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, af, 5, 0) } == 0 {
            let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
            let row_size = if is_ipv6 { 56 } else { 24 };
            let port_off = if is_ipv6 { 20 } else { 8 };
            let pid_off = if is_ipv6 { 52 } else { 20 };
            for i in 0..count {
                let base = 4 + i * row_size;
                if base + row_size > buf.len() {
                    break;
                }
                let port = u16::from_be_bytes([buf[base + port_off], buf[base + port_off + 1]]);
                if port == local_port {
                    return u32::from_ne_bytes(buf[base + pid_off..base + pid_off + 4].try_into().unwrap());
                }
            }
        }
    } else if protocol == 17 {
        unsafe { GetExtendedUdpTable(ptr::null_mut(), &mut size, 0, af, 1, 0) };
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe { GetExtendedUdpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, af, 1, 0) } == 0 {
            let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
            let row_size = if is_ipv6 { 28 } else { 12 };
            let port_off = if is_ipv6 { 20 } else { 4 };
            let pid_off = if is_ipv6 { 24 } else { 8 };
            for i in 0..count {
                let base = 4 + i * row_size;
                if base + row_size > buf.len() {
                    break;
                }
                let port = u16::from_be_bytes([buf[base + port_off], buf[base + port_off + 1]]);
                if port == local_port {
                    return u32::from_ne_bytes(buf[base + pid_off..base + pid_off + 4].try_into().unwrap());
                }
            }
        }
    }
    0
}