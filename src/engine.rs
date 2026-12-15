use crate::relay::{Socks5Relay, TcpNatEntry};
use crate::windivert::{
    WinDivertAddress, WinDivertApi, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED,
    WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_FLOW, WINDIVERT_LAYER_NETWORK,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::net::SocketAddrV4;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HWND, LPARAM, LUID, MAX_PATH, RECT};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW, SecurityImpersonation,
    TokenPrimary, LUID_AND_ATTRIBUTES, SE_IMPERSONATE_NAME, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, TerminateProcess, CREATE_NEW_PROCESS_GROUP, PROCESS_INFORMATION,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{Shell_NotifyIconGetRect, NOTIFYICONIDENTIFIER};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetForegroundWindow, GetShellWindow, GetWindow, GetWindowRect,
    GetWindowThreadProcessId, IsWindow, IsWindowVisible, PostMessageW, SetForegroundWindow,
    ShowWindow, GW_OWNER, SW_HIDE, WM_CLOSE,
};

const DISCORD_PHOENIX_TRAY_GUID: GUID = GUID {
    data1: 0x699E_423D,
    data2: 0x73DA,
    data3: 0x42BA,
    data4: [0xB9, 0x4E, 0x88, 0x1F, 0xF8, 0x67, 0x24, 0x67],
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapStatus {
    Allowed,
    DeniedByUser,
    DeniedBySystem,
    UserPromptRequired,
    NotDeclared,
    Unknown,
}

impl CapStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => "正常",
            Self::DeniedByUser => "已被用户关闭",
            Self::DeniedBySystem => "已被系统禁用",
            Self::UserPromptRequired => "未授权",
            Self::NotDeclared => "未声明",
            Self::Unknown => "检测中",
        }
    }

    pub fn is_denied(self) -> bool {
        matches!(
            self,
            Self::DeniedByUser
                | Self::DeniedBySystem
                | Self::UserPromptRequired
                | Self::NotDeclared
        )
    }

    fn severity(self) -> u8 {
        match self {
            Self::DeniedBySystem => 5,
            Self::DeniedByUser => 4,
            Self::UserPromptRequired => 3,
            Self::NotDeclared => 2,
            Self::Unknown => 1,
            Self::Allowed => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PermissionReport {
    pub checked: bool,
    pub mic_checked: bool,
    pub cam_checked: bool,
    pub mic: CapStatus,
    pub cam: CapStatus,
    pub media_checked: bool,
    pub media_pid: u32,
}

impl PermissionReport {
    pub const fn empty() -> Self {
        Self {
            checked: false,
            mic_checked: false,
            cam_checked: false,
            mic: CapStatus::Unknown,
            cam: CapStatus::Unknown,
            media_checked: false,
            media_pid: 0,
        }
    }

    pub fn record_mic(&mut self, status: CapStatus) {
        if !self.mic_checked || status.severity() > self.mic.severity() {
            self.mic = status;
        }
        self.mic_checked = true;
        self.checked = true;
    }

    pub fn record_cam(&mut self, status: CapStatus) {
        if !self.cam_checked || status.severity() > self.cam.severity() {
            self.cam = status;
        }
        self.cam_checked = true;
        self.checked = true;
    }

    pub fn is_all_allowed(&self) -> bool {
        self.mic_checked
            && self.cam_checked
            && self.mic == CapStatus::Allowed
            && self.cam == CapStatus::Allowed
    }

    pub fn has_denied(&self) -> bool {
        self.checked && (self.mic.is_denied() || self.cam.is_denied())
    }

    pub fn has_issue(&self) -> bool {
        self.checked && (self.mic != CapStatus::Allowed || self.cam != CapStatus::Allowed)
    }
}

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

    pub fn launch_discord(self: &Arc<Self>, fallback_fg: HWND) {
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
                .collect_all_discord_windows()
                .into_iter()
                .filter(|w| w.visible)
                .map(|w| w.hwnd as isize)
                .collect();
            let cur_fg = unsafe { GetForegroundWindow() };
            let fg = if !cur_fg.is_null() && unsafe { IsWindowVisible(cur_fg) } != 0 {
                cur_fg as isize
            } else {
                fallback_fg as isize
            };
            (existing, fg)
        } else {
            (HashSet::new(), 0)
        };

        let launched = try_spawn_medium_il(&cmd_line, &work_dir)
            || spawn_high_il_fallback(&cmd_line, &work_dir);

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
        let deadline = Instant::now() + Duration::from_secs(30);
        let minimize_to_tray = is_discord_minimize_to_tray_enabled();
        let mut tray_ready_since: Option<Instant> = None;

        while self.running.load(Ordering::Acquire) && Instant::now() < deadline {
            let tray_ready = self.is_discord_tray_ready();
            if tray_ready && tray_ready_since.is_none() {
                tray_ready_since = Some(Instant::now());
            }

            let windows = self.collect_all_discord_windows();
            if let Some(target) = windows.iter().find(|w| {
                is_main_discord_window(w)
                    && w.visible
                    && !existing_hwnds.contains(&(w.hwnd as isize))
            }) {
                if tray_ready && target.cloaked == 0 {
                    thread::sleep(Duration::from_millis(150));
                    if unsafe { IsWindow(target.hwnd) != 0 && IsWindowVisible(target.hwnd) != 0 } {
                        self.close_or_hide_main_window(target.hwnd, prev_fg, minimize_to_tray);
                    }
                    // 短暂复查 400ms，确认窗口已收起且未立即二次弹出
                    let mut stayed_hidden = true;
                    for _ in 0..8 {
                        if !self.running.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                        let reappeared = self.collect_all_discord_windows().into_iter().any(|w| {
                            is_main_discord_window(&w)
                                && w.visible
                                && !existing_hwnds.contains(&(w.hwnd as isize))
                        });
                        if reappeared {
                            stayed_hidden = false;
                            break;
                        }
                    }
                    if stayed_hidden {
                        return;
                    }
                } else if tray_ready
                    && target.cloaked != 0
                    && tray_ready_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(3))
                {
                    self.close_or_hide_main_window(target.hwnd, prev_fg, minimize_to_tray);
                    return;
                }
            } else if tray_ready_since
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(2500))
            {
                return;
            }

            thread::sleep(Duration::from_millis(50));
        }
    }

    fn close_or_hide_main_window(&self, hwnd: HWND, prev_fg: HWND, minimize_to_tray: bool) {
        if minimize_to_tray {
            unsafe {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(50));
                if unsafe { IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 } {
                    dwm_flush();
                    return;
                }
            }
        }

        unsafe {
            ShowWindow(hwnd, SW_HIDE);
            dwm_flush();
            if GetForegroundWindow() == hwnd
                && !prev_fg.is_null()
                && prev_fg != hwnd
                && IsWindow(prev_fg) != 0
                && IsWindowVisible(prev_fg) != 0
            {
                SetForegroundWindow(prev_fg);
                dwm_flush();
            }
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

    pub fn check_discord_permissions(&self) -> PermissionReport {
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
            return PermissionReport::empty();
        }
        let count = (bytes_needed as usize / std::mem::size_of::<u32>()).min(pids.len());
        let mut report = PermissionReport::empty();

        for &pid in &pids[..count] {
            if pid <= 4 || !self.is_discord_pid(pid) {
                continue;
            }
            let Some(path) = get_process_path_lower(pid) else {
                continue;
            };
            if !is_media_capable_discord_path(&self.discord_dir_lower, &path) {
                continue;
            }

            if path.ends_with("\\discord_media.exe") {
                report.media_checked = true;
                report.media_pid = pid;
            }

            if let Some(mic) = check_process_capability(pid, "microphone") {
                report.record_mic(mic);
            }
            if let Some(cam) = check_process_capability(pid, "webcam") {
                report.record_cam(cam);
            }
        }

        report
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

    fn collect_all_discord_windows(&self) -> Vec<DiscordWindowInfo> {
        struct EnumCtx<'a> {
            engine: &'a ProxyEngine,
            results: Vec<DiscordWindowInfo>,
        }

        unsafe extern "system" fn enum_discord_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam as *mut EnumCtx<'_>);
            if !GetWindow(hwnd, GW_OWNER).is_null() {
                return 1;
            }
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
                let width = rect.right - rect.left;
                let height = rect.bottom - rect.top;
                let visible = IsWindowVisible(hwnd) != 0;
                let cloaked = get_window_cloaked(hwnd);
                let class_name = get_window_class_name(hwnd);
                ctx.results.push(DiscordWindowInfo {
                    hwnd,
                    class_name,
                    visible,
                    cloaked,
                    width,
                    height,
                });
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

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct DiscordWindowInfo {
    hwnd: HWND,
    class_name: String,
    visible: bool,
    cloaked: u32,
    width: i32,
    height: i32,
}

fn is_main_discord_window(w: &DiscordWindowInfo) -> bool {
    !w.class_name.eq_ignore_ascii_case("tray_icon_app")
        && (w.class_name == "Zed::Window" || (w.width >= 500 && w.height >= 350))
}

fn enable_impersonate_privilege() {
    unsafe {
        let mut raw_token: HANDLE = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        ) == 0
        {
            return;
        }
        let _token = HandleGuard(raw_token);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(ptr::null(), SE_IMPERSONATE_NAME, &mut luid) == 0 {
            return;
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(raw_token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut());
    }
}

fn try_spawn_medium_il(cmd_line: &str, work_dir: &Path) -> bool {
    let mut shell_hwnd: HWND = ptr::null_mut();
    for _ in 0..20 {
        shell_hwnd = unsafe { GetShellWindow() };
        if !shell_hwnd.is_null() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if shell_hwnd.is_null() {
        return false;
    }

    let mut shell_pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
    }
    if shell_pid <= 4 {
        return false;
    }

    enable_impersonate_privilege();

    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid) };
    if raw_proc.is_null() {
        return false;
    }
    let shell_proc = HandleGuard(raw_proc);

    let mut raw_shell_token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(shell_proc.0, TOKEN_DUPLICATE, &mut raw_shell_token) } == 0 {
        return false;
    }
    let shell_token = HandleGuard(raw_shell_token);

    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
    let mut raw_primary: HANDLE = ptr::null_mut();
    if unsafe {
        DuplicateTokenEx(
            shell_token.0,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut raw_primary,
        )
    } == 0
    {
        return false;
    }
    let primary_token = HandleGuard(raw_primary);

    let mut cmd_wide = to_wide_str(cmd_line);
    let dir_wide: Vec<u16> = work_dir.to_string_lossy().encode_utf16().chain(Some(0)).collect();

    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let ok = CreateProcessWithTokenW(
            primary_token.0,
            0,
            ptr::null(),
            cmd_wide.as_mut_ptr(),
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
    }
}

fn spawn_high_il_fallback(cmd_line: &str, work_dir: &Path) -> bool {
    let mut cmd_wide = to_wide_str(cmd_line);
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
            true
        } else {
            false
        }
    }
}

fn is_discord_minimize_to_tray_enabled() -> bool {
    let Ok(app_data) = std::env::var("APPDATA") else {
        return true;
    };
    let path = PathBuf::from(app_data).join("discord").join("settings.json");
    let Ok(content) = fs::read_to_string(path) else {
        return true;
    };
    parse_minimize_to_tray(&content)
}

fn parse_minimize_to_tray(json: &str) -> bool {
    const NEEDLE: &str = "\"MINIMIZE_TO_TRAY\"";
    let mut search_from = 0usize;
    while let Some(rel_idx) = json[search_from..].find(NEEDLE) {
        let key_start = search_from + rel_idx;
        let mut rest = json[key_start + NEEDLE.len()..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            rest = after_colon.trim_start();
            if let Some(after_false) = rest.strip_prefix("false") {
                let next_ok = after_false.chars().next().is_none_or(|c| {
                    c == ',' || c == '}' || c.is_ascii_whitespace()
                });
                if next_ok {
                    return false;
                }
            }
            return true;
        }
        search_from = key_start + NEEDLE.len();
    }
    true
}

type FnDwmFlush = unsafe extern "system" fn() -> i32;
type FnDwmGetWindowAttribute = unsafe extern "system" fn(HWND, u32, *mut c_void, u32) -> i32;
const DWMWA_CLOAKED: u32 = 14;

struct DwmApi {
    flush: Option<FnDwmFlush>,
    get_attr: Option<FnDwmGetWindowAttribute>,
}

static DWM_API: OnceLock<Option<DwmApi>> = OnceLock::new();

fn get_dwm_api() -> Option<&'static DwmApi> {
    DWM_API
        .get_or_init(|| unsafe {
            let dll = to_wide_str("dwmapi.dll");
            let module = LoadLibraryW(dll.as_ptr());
            if module.is_null() {
                return None;
            }
            let flush = GetProcAddress(module, b"DwmFlush\0".as_ptr())
                .map(|p| std::mem::transmute::<_, FnDwmFlush>(p));
            let get_attr = GetProcAddress(module, b"DwmGetWindowAttribute\0".as_ptr())
                .map(|p| std::mem::transmute::<_, FnDwmGetWindowAttribute>(p));
            Some(DwmApi { flush, get_attr })
        })
        .as_ref()
}

fn dwm_flush() {
    if let Some(api) = get_dwm_api() {
        if let Some(func) = api.flush {
            unsafe {
                let _ = func();
            }
        }
    }
}

fn get_window_cloaked(hwnd: HWND) -> u32 {
    let Some(api) = get_dwm_api() else {
        return 0;
    };
    let Some(func) = api.get_attr else {
        return 0;
    };
    let mut cloaked = 0u32;
    let hr = unsafe {
        func(
            hwnd,
            DWMWA_CLOAKED,
            &mut cloaked as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if hr == 0 {
        cloaked
    } else {
        0
    }
}

fn get_window_class_name(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len > 0 {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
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

#[inline]
fn is_media_capable_discord_path(discord_dir_lower: &str, path_lower: &str) -> bool {
    path_lower.starts_with(discord_dir_lower)
        && (path_lower.ends_with("\\discord.exe") || path_lower.ends_with("\\discord_media.exe"))
}

type FnRoInitialize = unsafe extern "system" fn(i32) -> i32;
type FnWindowsCreateString = unsafe extern "system" fn(*const u16, u32, *mut *mut c_void) -> i32;
type FnWindowsDeleteString = unsafe extern "system" fn(*mut c_void) -> i32;
type FnRoGetActivationFactory =
    unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32;
type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;
type FnCreateWithPidForUser = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    u32,
    *mut *mut c_void,
) -> i32;
type FnCheckAccess = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;

struct WinRtCapApi {
    ro_init: FnRoInitialize,
    win_create_str: FnWindowsCreateString,
    win_delete_str: FnWindowsDeleteString,
    ro_get_factory: FnRoGetActivationFactory,
}

unsafe impl Send for WinRtCapApi {}
unsafe impl Sync for WinRtCapApi {}

static WINRT_CAP_API: OnceLock<Option<WinRtCapApi>> = OnceLock::new();

const IID_APP_CAPABILITY_STATICS: GUID = GUID {
    data1: 0x7C35_3E2A,
    data2: 0x46EE,
    data3: 0x44E5,
    data4: [0xAF, 0x3D, 0x6A, 0xD3, 0xFC, 0x49, 0xBD, 0x22],
};

fn get_winrt_cap_api() -> Option<&'static WinRtCapApi> {
    WINRT_CAP_API
        .get_or_init(|| unsafe {
            let dll = to_wide_str("combase.dll");
            let module = LoadLibraryW(dll.as_ptr());
            if module.is_null() {
                return None;
            }
            let ro_init = GetProcAddress(module, b"RoInitialize\0".as_ptr())?;
            let win_create_str = GetProcAddress(module, b"WindowsCreateString\0".as_ptr())?;
            let win_delete_str = GetProcAddress(module, b"WindowsDeleteString\0".as_ptr())?;
            let ro_get_factory = GetProcAddress(module, b"RoGetActivationFactory\0".as_ptr())?;
            Some(WinRtCapApi {
                ro_init: std::mem::transmute(ro_init),
                win_create_str: std::mem::transmute(win_create_str),
                win_delete_str: std::mem::transmute(win_delete_str),
                ro_get_factory: std::mem::transmute(ro_get_factory),
            })
        })
        .as_ref()
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    let vtbl = *(obj as *const *const usize);
    let release: FnRelease = std::mem::transmute(*vtbl.add(2));
    release(obj);
}

fn check_process_capability(pid: u32, cap_name: &str) -> Option<CapStatus> {
    let api = get_winrt_cap_api()?;
    unsafe {
        // RO_INIT_MULTITHREADED = 1; 兼容已按 STA/MTA 初始化的线程 (S_FALSE / RPC_E_CHANGED_MODE)
        let hr_init = (api.ro_init)(1);
        const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
        if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
            return None;
        }

        let cls_wide = to_wide_str("Windows.Security.Authorization.AppCapabilityAccess.AppCapability");
        let cap_wide = to_wide_str(cap_name);
        let mut cls_hstr: *mut c_void = ptr::null_mut();
        let mut cap_hstr: *mut c_void = ptr::null_mut();

        if (api.win_create_str)(cls_wide.as_ptr(), (cls_wide.len() - 1) as u32, &mut cls_hstr) < 0 {
            return None;
        }
        if (api.win_create_str)(cap_wide.as_ptr(), (cap_wide.len() - 1) as u32, &mut cap_hstr) < 0 {
            (api.win_delete_str)(cls_hstr);
            return None;
        }

        let mut factory: *mut c_void = ptr::null_mut();
        let hr_fac = (api.ro_get_factory)(cls_hstr, &IID_APP_CAPABILITY_STATICS, &mut factory);
        if hr_fac < 0 || factory.is_null() {
            (api.win_delete_str)(cap_hstr);
            (api.win_delete_str)(cls_hstr);
            return None;
        }

        let fac_vtbl = *(factory as *const *const usize);
        let create_fn: FnCreateWithPidForUser = std::mem::transmute(*fac_vtbl.add(9));
        let mut app_cap: *mut c_void = ptr::null_mut();
        let hr_create = create_fn(factory, ptr::null_mut(), cap_hstr, pid, &mut app_cap);

        let result = if hr_create >= 0 && !app_cap.is_null() {
            let cap_vtbl = *(app_cap as *const *const usize);
            let check_fn: FnCheckAccess = std::mem::transmute(*cap_vtbl.add(9));
            let mut raw_status = -1i32;
            let hr_chk = check_fn(app_cap, &mut raw_status);
            com_release(app_cap);
            if hr_chk >= 0 {
                Some(match raw_status {
                    0 => CapStatus::DeniedBySystem,
                    1 => CapStatus::NotDeclared,
                    2 => CapStatus::DeniedByUser,
                    3 => CapStatus::UserPromptRequired,
                    4 => CapStatus::Allowed,
                    _ => CapStatus::Unknown,
                })
            } else {
                None
            }
        } else {
            None
        };

        com_release(factory);
        (api.win_delete_str)(cap_hstr);
        (api.win_delete_str)(cls_hstr);
        result
    }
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
        guid_eq, is_core_discord_path, is_media_capable_discord_path, is_proxied_discord_path,
        parse_guid, parse_minimize_to_tray, parse_version_segments, CapStatus, PermissionReport,
        DISCORD_PHOENIX_TRAY_GUID,
    };

    #[test]
    fn parse_minimize_to_tray_handles_defaults_and_explicit_values() {
        assert!(parse_minimize_to_tray("{}"));
        assert!(parse_minimize_to_tray(r#"{"MINIMIZE_TO_TRAY": true}"#));
        assert!(!parse_minimize_to_tray(r#"{"MINIMIZE_TO_TRAY": false}"#));
        assert!(!parse_minimize_to_tray(
            "{\n  \"IS_MAXIMIZED\": false,\n  \"MINIMIZE_TO_TRAY\" : false,\n  \"OPEN_ON_STARTUP\": true\n}"
        ));
        assert!(parse_minimize_to_tray(r#"{"OTHER_MINIMIZE_TO_TRAY": false}"#));
        assert!(!parse_minimize_to_tray(r#"{"OPEN_ON_STARTUP": true, "MINIMIZE_TO_TRAY": false}"#));
    }

    #[test]
    fn media_capable_paths_and_permission_report_work() {
        let dir = r"c:\users\demo\appdata\local\discord\";
        assert!(is_media_capable_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord.exe"
        ));
        assert!(is_media_capable_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord_media.exe"
        ));
        assert!(!is_media_capable_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\discord helper (crash handler).exe"
        ));
        assert!(!is_media_capable_discord_path(
            dir,
            r"c:\users\demo\appdata\local\discord\phoenix-2.0.101321\modules\discord_clips-0\discord_clips\discord_clips.exe"
        ));
        assert!(!is_media_capable_discord_path(
            dir,
            r"c:\users\demo\appdata\local\temp\updater_bootstrap.exe"
        ));

        let mut ok_rep = PermissionReport::empty();
        ok_rep.record_mic(CapStatus::Allowed);
        ok_rep.record_cam(CapStatus::Allowed);
        assert_eq!(ok_rep.mic, CapStatus::Allowed);
        assert_eq!(ok_rep.cam, CapStatus::Allowed);
        assert!(ok_rep.is_all_allowed());
        assert!(!ok_rep.has_issue());
        assert!(!ok_rep.has_denied());

        let mut warn_rep = PermissionReport::empty();
        warn_rep.record_mic(CapStatus::UserPromptRequired);
        warn_rep.record_cam(CapStatus::Allowed);
        assert!(!warn_rep.is_all_allowed());
        assert!(warn_rep.has_issue());
        assert!(warn_rep.has_denied());

        let mut denied_rep = PermissionReport::empty();
        denied_rep.record_mic(CapStatus::Allowed);
        denied_rep.record_cam(CapStatus::DeniedByUser);
        assert!(denied_rep.has_denied());
        assert!(denied_rep.has_issue());
    }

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