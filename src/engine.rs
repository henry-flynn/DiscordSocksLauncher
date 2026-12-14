use crate::relay::{Socks5Relay, TcpNatEntry};
use crate::windivert::{
    WinDivertAddress, WinDivertApi, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED,
    WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_FLOW, WINDIVERT_LAYER_NETWORK,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HWND, LPARAM, MAX_PATH, RECT};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    CREATE_NEW_PROCESS_GROUP, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{Shell_NotifyIconGetRect, NOTIFYICONIDENTIFIER};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetShellWindow, GetWindow, GetWindowRect,
    GetWindowThreadProcessId, IsWindow, IsWindowVisible, SendMessageTimeoutW, SetForegroundWindow,
    SetWindowPos, ShowWindow, GW_OWNER, HWND_BOTTOM, SMTO_ABORTIFHUNG, SWP_FRAMECHANGED,
    SWP_HIDEWINDOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SW_HIDE, WM_NCACTIVATE,
};

const DISCORD_PHOENIX_TRAY_GUID: GUID = GUID {
    data1: 0x699E_423D,
    data2: 0x73DA,
    data3: 0x42BA,
    data4: [0xB9, 0x4E, 0x88, 0x1F, 0xF8, 0x67, 0x24, 0x67],
};

pub struct ProxyEngine {
    wd: Arc<WinDivertApi>,
    pub relay: Arc<Socks5Relay>,
    discord_dir_lower: String,
    pid_cache: RwLock<HashMap<u32, bool>>,
    port_owner_cache: RwLock<HashMap<u32, bool>>,
    flow_handle: AtomicUsize,
    net_handle: AtomicUsize,
    pub running: AtomicBool,
    pub initial_hide_done: AtomicBool,
    pub launched_phoenix: AtomicBool,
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

        Ok(Arc::new(Self {
            wd,
            relay,
            discord_dir_lower: dir_str,
            pid_cache: RwLock::new(HashMap::with_capacity(128)),
            port_owner_cache: RwLock::new(HashMap::with_capacity(256)),
            flow_handle: AtomicUsize::new(0),
            net_handle: AtomicUsize::new(0),
            running: AtomicBool::new(false),
            initial_hide_done: AtomicBool::new(true),
            launched_phoenix: AtomicBool::new(false),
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

    pub fn launch_discord(self: &Arc<Self>) {
        let Ok(local_app) = std::env::var("LOCALAPPDATA") else {
            return;
        };
        let discord_root = PathBuf::from(local_app).join("Discord");
        let root_discord_exe = discord_root.join("Discord.exe");
        let update_exe = discord_root.join("Update.exe");

        let (cmd_line, work_dir, use_hide_watcher) = if let Some(phoenix_exe) =
            Self::find_latest_versioned_file(&discord_root, "phoenix-", "Discord.exe")
        {
            let dir = phoenix_exe.parent().unwrap_or(&discord_root).to_path_buf();
            // 新版 Phoenix 使用 --start-minimized 会残留无内容透明外壳，改为正常启动后自动隐藏主窗口
            (format!("\"{}\"", phoenix_exe.display()), dir, true)
        } else if root_discord_exe.exists() {
            (
                format!("\"{}\"", root_discord_exe.display()),
                discord_root,
                true,
            )
        } else if update_exe.exists() {
            (
                format!(
                    "\"{}\" --processStart Discord.exe --process-start-args \"--start-minimized\"",
                    update_exe.display()
                ),
                discord_root,
                false,
            )
        } else if let Some(latest_exe) =
            Self::find_latest_versioned_file(&discord_root, "app-", "Discord.exe")
        {
            let dir = latest_exe.parent().unwrap_or(&discord_root).to_path_buf();
            (format!("\"{}\" --start-minimized", latest_exe.display()), dir, false)
        } else {
            return;
        };

        self.launched_phoenix.store(use_hide_watcher, Ordering::Release);

        let (existing_hwnds, prev_fg): (HashSet<isize>, isize) = if use_hide_watcher {
            let existing = self
                .collect_visible_discord_windows()
                .into_iter()
                .map(|(h, _, _)| h as isize)
                .collect();
            let fg = unsafe { GetForegroundWindow() } as isize;
            (existing, fg)
        } else {
            (HashSet::new(), 0)
        };

        let mut cmd_wide: Vec<u16> = cmd_line.encode_utf16().chain(Some(0)).collect();
        let dir_wide: Vec<u16> = work_dir.to_string_lossy().encode_utf16().chain(Some(0)).collect();

        let launched = unsafe {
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
                true
            } else {
                false
            }
        };

        if launched && use_hide_watcher {
            self.initial_hide_done.store(false, Ordering::Release);
            let engine = self.clone();
            if thread::Builder::new()
                .name("discord-hide-watcher".into())
                .spawn(move || {
                    engine.watch_and_hide_initial_windows(existing_hwnds, prev_fg);
                })
                .is_err()
            {
                self.initial_hide_done.store(true, Ordering::Release);
            }
        } else {
            self.initial_hide_done.store(true, Ordering::Release);
        }
    }

    fn watch_and_hide_initial_windows(&self, existing_hwnds: HashSet<isize>, prev_fg_raw: isize) {
        struct DoneGuard<'a>(&'a AtomicBool);
        impl Drop for DoneGuard<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _done = DoneGuard(&self.initial_hide_done);

        let prev_fg = prev_fg_raw as HWND;
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut hidden_hwnds = HashSet::new();

        while self.running.load(Ordering::Acquire) && Instant::now() < deadline {
            for (hwnd, w, h) in self.collect_visible_discord_windows() {
                let key = hwnd as isize;
                if w < 150 || h < 150 || existing_hwnds.contains(&key) || hidden_hwnds.contains(&key) {
                    continue;
                }
                unsafe {
                    hide_window_cleanly(hwnd, prev_fg);
                }
                hidden_hwnds.insert(key);
                if w >= 500 && h >= 350 {
                    // 短暂二次复查，防止 Phoenix 初始化末尾再次 ShowWindow 导致边框残留
                    for _ in 0..6 {
                        if !self.running.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                        unsafe {
                            if IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 {
                                hide_window_cleanly(hwnd, prev_fg);
                            }
                        }
                    }
                    return;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn is_discord_tray_ready(&self) -> bool {
        for guid in self.collect_discord_tray_guids() {
            let id = NOTIFYICONIDENTIFIER {
                cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
                hWnd: ptr::null_mut(),
                uID: 0,
                guidItem: guid,
            };
            let mut rect: RECT = unsafe { std::mem::zeroed() };
            let hr = unsafe { Shell_NotifyIconGetRect(&id, &mut rect) };
            if hr >= 0 {
                return true;
            }
        }
        false
    }

    fn collect_discord_tray_guids(&self) -> Vec<GUID> {
        let mut guids = vec![DISCORD_PHOENIX_TRAY_GUID];
        let subkey = to_wide_str("Control Panel\\NotifyIconSettings");
        let mut root_key: HKEY = ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut root_key) } != 0 {
            return guids;
        }

        let val_exe = to_wide_str("ExecutablePath");
        let val_guid = to_wide_str("IconGuid");
        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 128];
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            index += 1;

            let mut item_key: HKEY = ptr::null_mut();
            if unsafe { RegOpenKeyExW(root_key, name_buf.as_ptr(), 0, KEY_READ, &mut item_key) } == 0 {
                if let Some(exe_path) = read_reg_sz(item_key, &val_exe) {
                    let lower = exe_path.to_ascii_lowercase();
                    if lower.starts_with(&self.discord_dir_lower) || lower.contains("\\discord\\") {
                        if let Some(guid_str) = read_reg_sz(item_key, &val_guid) {
                            if let Some(g) = parse_guid(&guid_str) {
                                if !guids.iter().any(|existing| guid_eq(existing, &g)) {
                                    guids.push(g);
                                }
                            }
                        }
                    }
                }
                unsafe {
                    RegCloseKey(item_key);
                }
            }
        }
        unsafe {
            RegCloseKey(root_key);
        }
        guids
    }

    fn collect_visible_discord_windows(&self) -> Vec<(HWND, i32, i32)> {
        struct EnumCtx<'a> {
            engine: &'a ProxyEngine,
            results: Vec<(HWND, i32, i32)>,
        }

        unsafe extern "system" fn enum_discord_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            if IsWindowVisible(hwnd) == 0 || !GetWindow(hwnd, GW_OWNER).is_null() {
                return 1;
            }
            let ctx = &mut *(lparam as *mut EnumCtx<'_>);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid <= 4 || !ctx.engine.is_discord_pid(pid) {
                return 1;
            }
            let is_core = get_process_path_lower(pid)
                .is_some_and(|p| is_core_discord_path(&ctx.engine.discord_dir_lower, &p));
            if !is_core {
                return 1;
            }
            let mut rect: RECT = std::mem::zeroed();
            if GetWindowRect(hwnd, &mut rect) != 0 {
                let w = rect.right - rect.left;
                let h = rect.bottom - rect.top;
                ctx.results.push((hwnd, w, h));
            }
            1
        }

        let mut ctx = EnumCtx {
            engine: self,
            results: Vec::new(),
        };
        unsafe {
            EnumWindows(Some(enum_discord_windows_proc), &mut ctx as *mut _ as LPARAM);
        }
        ctx.results
    }

    pub fn find_latest_versioned_file(
        discord_root: &Path,
        prefix: &str,
        file_name: &str,
    ) -> Option<PathBuf> {
        let prefix_lower = prefix.to_ascii_lowercase();
        std::fs::read_dir(discord_root)
            .ok()?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .filter(|p| p.is_dir())
            .filter_map(|dir| {
                let name = dir.file_name()?.to_str()?;
                let name_lower = name.to_ascii_lowercase();
                let suffix = name_lower.strip_prefix(&prefix_lower)?;
                let ver = parse_version_segments(suffix);
                let target = dir.join(file_name);
                target.exists().then(|| (ver, name_lower, target))
            })
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
            .map(|(_, _, target)| target)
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
                if let Some(path) = get_process_path_lower(pid) {
                    if is_core_discord_path(&self.discord_dir_lower, &path) {
                        discord_count += 1;
                    }
                }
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
            let is_discord = is_proxied_discord_path(&self.discord_dir_lower, &path);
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

unsafe fn hide_window_cleanly(hwnd: HWND, prev_fg: HWND) {
    // 1. 通知非客户区失活，去掉 Windows 11 紫色激活边框
    let _ = SendMessageTimeoutW(
        hwnd,
        WM_NCACTIVATE,
        0,
        0,
        SMTO_ABORTIFHUNG,
        200,
        ptr::null_mut(),
    );
    // 2. 压至 Z 序底部并强制 DWM 重算非客户区框架与阴影，同时隐藏（不置最小化标志，确保托盘单击可直接恢复）
    SetWindowPos(
        hwnd,
        HWND_BOTTOM,
        0,
        0,
        0,
        0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_HIDEWINDOW,
    );
    ShowWindow(hwnd, SW_HIDE);

    // 3. 将前台焦点切回原激活窗口（或桌面 Shell），触发 DWM 立刻销毁残留边框/阴影
    let target_fg = if !prev_fg.is_null()
        && prev_fg != hwnd
        && IsWindow(prev_fg) != 0
        && IsWindowVisible(prev_fg) != 0
    {
        prev_fg
    } else {
        GetShellWindow()
    };
    if !target_fg.is_null() && target_fg != hwnd {
        SetForegroundWindow(target_fg);
    }
}

fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn read_reg_sz(hkey: HKEY, value_name: &[u16]) -> Option<String> {
    let mut ty = 0u32;
    let mut bytes = [0u8; 520];
    let mut len = bytes.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut ty,
            bytes.as_mut_ptr(),
            &mut len,
        )
    };
    if rc != 0 || ty != REG_SZ || len < 2 {
        return None;
    }
    let wide_len = (len as usize / 2).min(bytes.len() / 2);
    let mut wide = Vec::with_capacity(wide_len);
    for i in 0..wide_len {
        let code = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
        if code == 0 {
            break;
        }
        wide.push(code);
    }
    Some(String::from_utf16_lossy(&wide))
}

fn parse_guid(s: &str) -> Option<GUID> {
    let trimmed = s.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(p1, 16).ok()?;
    let data2 = u16::from_str_radix(p2, 16).ok()?;
    let data3 = u16::from_str_radix(p3, 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0] = u8::from_str_radix(&p4[0..2], 16).ok()?;
    data4[1] = u8::from_str_radix(&p4[2..4], 16).ok()?;
    for i in 0..6 {
        data4[2 + i] = u8::from_str_radix(&p5[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

#[inline]
fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[inline]
fn is_proxied_discord_path(discord_dir_lower: &str, path_lower: &str) -> bool {
    path_lower.starts_with(discord_dir_lower) || path_lower.ends_with("\\updater_bootstrap.exe")
}

#[inline]
fn is_core_discord_path(discord_dir_lower: &str, path_lower: &str) -> bool {
    path_lower.ends_with("\\updater_bootstrap.exe")
        || (path_lower.starts_with(discord_dir_lower)
            && (path_lower.ends_with("\\discord.exe") || path_lower.ends_with("\\update.exe")))
}

fn parse_version_segments(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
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

#[cfg(test)]
mod tests {
    use super::{
        guid_eq, is_core_discord_path, is_proxied_discord_path, parse_guid, parse_version_segments,
        DISCORD_PHOENIX_TRAY_GUID,
    };

    #[test]
    fn parse_guid_matches_phoenix_tray_guid() {
        let parsed = parse_guid("{699E423D-73DA-42BA-B94E-881FF8672467}").unwrap();
        assert!(guid_eq(&parsed, &DISCORD_PHOENIX_TRAY_GUID));
        assert!(parse_guid("not-a-guid").is_none());
    }

    #[test]
    fn version_segments_compare_numerically() {
        assert!(parse_version_segments("2.0.101321") > parse_version_segments("2.0.99999"));
        assert!(parse_version_segments("1.0.9010") > parse_version_segments("1.0.9009"));
    }

    #[test]
    fn proxied_and_core_paths_match_phoenix_and_legacy() {
        let dir = r"c:\users\demo\appdata\local\discord\";

        assert!(is_proxied_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord.exe"
        ));
        assert!(is_proxied_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord_media.exe"
        ));
        assert!(is_proxied_discord_path(
            dir,
            r"c:\users\demo\appdata\local\temp\updater_bootstrap.exe"
        ));
        assert!(!is_proxied_discord_path(dir, r"c:\windows\system32\svchost.exe"));

        assert!(is_core_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord.exe"
        ));
        assert!(is_core_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\update.exe"
        ));
        assert!(is_core_discord_path(
            dir,
            r"c:\users\demo\appdata\local\temp\updater_bootstrap.exe"
        ));
        assert!(!is_core_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discordsystemhelper.exe"
        ));
        assert!(!is_core_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\modules\discord_clips-0\discord_clips\discord_clips.exe"
        ));
    }
}