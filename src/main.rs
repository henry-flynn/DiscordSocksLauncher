#![windows_subsystem = "windows"]

mod engine;
mod relay;
mod windivert;

use engine::{CapStatus, PermissionReport, ProxyEngine};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, HMODULE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, InvalidateRect, SetBkColor, SetTextColor, UpdateWindow,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, FF_SWISS, FW_NORMAL,
    FW_SEMIBOLD, HBRUSH, HDC, HFONT, OUT_DEFAULT_PRECIS,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, GetWindowTextW, IsWindowVisible, KillTimer, LoadCursorW,
    LoadIconW, LoadImageW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW,
    RegisterWindowMessageW, SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage, BS_DEFPUSHBUTTON,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWL_EXSTYLE, HICON, HMENU, IDC_ARROW,
    IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE, MB_ICONERROR, MB_OK,
    MF_SEPARATOR, MF_STRING, MSG, MSGFLT_ALLOW, SC_MINIMIZE, SM_CXSMICON, SM_CYSMICON,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_RESTORE,
    SW_SHOW, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_CTLCOLORDLG, WM_CTLCOLORSTATIC, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL,
    WM_RBUTTONUP, WM_SETFONT, WM_SYSCOMMAND, WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CAPTION,
    WS_CHILD, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_POPUP,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

const SS_LEFT: u32 = 0x0000;
const SS_CENTERIMAGE: u32 = 0x0200;
const ES_CENTER: u32 = 0x0001;
const ES_NUMBER: u32 = 0x2000;

const WINDOW_TITLE: &str = concat!("Discord SOCKS5 透明代理启动器 v", env!("CARGO_PKG_VERSION"));
const HEADER_TITLE: &str = concat!("Discord 透明代理引擎 v", env!("CARGO_PKG_VERSION"), " (WinDivert -> SOCKS5)");

const WM_TRAY: u32 = WM_APP + 1;
const WM_STARTUP_ERR: u32 = WM_APP + 2;
const WM_AUTO_HIDE: u32 = WM_APP + 3;
const WM_PERM_ALERT: u32 = WM_APP + 4;
const TIMER_WATCHDOG: usize = 1;
const TIMER_UI: usize = 2;
const TIMER_PERM_HIDE: usize = 3;

const ID_EDIT_PORT: usize = 101;
const ID_BTN_SAVE: usize = 102;
const ID_BTN_LAUNCH: usize = 103;
const ID_BTN_HIDE: usize = 104;
const ID_BTN_EXIT: usize = 105;
const ID_BTN_PERM_MIC: usize = 106;
const ID_BTN_PERM_CAM: usize = 107;
const ID_MENU_SHOW: usize = 201;
const ID_MENU_LAUNCH: usize = 202;
const ID_MENU_EXIT: usize = 203;

// 启动阶段状态: 0=等待v2rayN, 1=发现v2rayN等待2秒, 2=正在启动Discord, 3=运行中
static START_PHASE: AtomicU8 = AtomicU8::new(0);
static SKIP_WAIT_FLAG: AtomicBool = AtomicBool::new(false);
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

struct AppState {
    config_path: PathBuf,
    proxy_addr: Arc<RwLock<SocketAddrV4>>,
    engine: Arc<ProxyEngine>,
    app_icon_sm: HICON,
    bg_brush: HBRUSH,
    font_normal: HFONT,
    font_bold: HFONT,
    h_tray: HWND,
    h_main: HWND,
    h_status: HWND,
    h_edit_port: HWND,
    h_procs: HWND,
    h_tunnels: HWND,
    h_traffic: HWND,
    h_perm_lbl: HWND,
    h_perm_mic: HWND,
    h_perm_cam: HWND,
    discord_seen: AtomicBool,
    zero_ticks: AtomicU8,
    wait_ticks: AtomicU8,
    visible: AtomicBool,
    tray_added: AtomicBool,
    auto_hide_completed: AtomicBool,
    perm_hold_auto_hide: AtomicBool,
    last_perm: RwLock<PermissionReport>,
    last_alert_sig: RwLock<Option<(u32, CapStatus, CapStatus)>>,
    tray_tip: RwLock<String>,
}

unsafe impl Send for AppState {}
unsafe impl Sync for AppState {}

static APP: OnceLock<AppState> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn load_config(path: &Path) -> SocketAddrV4 {
    let mut port = 7890u16;
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("port=") {
                if let Some(p) = parse_port_input(val) {
                    port = p;
                    break;
                }
            } else if let Some(val) = trimmed.strip_prefix("proxy=") {
                if let Ok(addr) = val.trim().parse::<SocketAddrV4>() {
                    if addr.port() > 0 {
                        port = addr.port();
                        break;
                    }
                }
            }
        }
    }
    SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)
}

fn save_config(path: &Path, port: u16) {
    let _ = fs::write(path, format!("port={port}\r\n"));
}

fn parse_port_input(raw: &str) -> Option<u16> {
    raw.trim().parse::<u16>().ok().filter(|&p| p > 0)
}

fn load_ico_from_path(path: &Path) -> HICON {
    let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let h = unsafe {
        LoadImageW(
            ptr::null_mut(),
            w.as_ptr(),
            IMAGE_ICON,
            0,
            0,
            LR_LOADFROMFILE | LR_DEFAULTSIZE,
        )
    };
    if !h.is_null() {
        h as HICON
    } else {
        ptr::null_mut()
    }
}

fn load_app_icon(h_inst: HMODULE) -> HICON {
    // 1. 优先读取编译期嵌入 EXE 资源的图标 (ID = 1)
    let embedded = unsafe { LoadIconW(h_inst, 1 as *const u16) };
    if !embedded.is_null() {
        return embedded;
    }

    // 2. 回退读取本地 Discord 根目录或 phoenix-* / app-* 目录的 app.ico
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let discord_root = PathBuf::from(local_app).join("Discord");
        let root_ico = discord_root.join("app.ico");
        if root_ico.exists() {
            let icon = load_ico_from_path(&root_ico);
            if !icon.is_null() {
                return icon;
            }
        }
        if let Some(ico_path) = ProxyEngine::find_latest_versioned_file(&discord_root, "phoenix-", "app.ico")
            .or_else(|| ProxyEngine::find_latest_versioned_file(&discord_root, "app-", "app.ico"))
        {
            let icon = load_ico_from_path(&ico_path);
            if !icon.is_null() {
                return icon;
            }
        }
    }

    // 3. 系统默认应用图标兜底，防止出现空图标句柄
    unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) }
}

fn load_small_app_icon(h_inst: HMODULE, fallback: HICON) -> HICON {
    unsafe {
        let cx = GetSystemMetrics(SM_CXSMICON);
        let cy = GetSystemMetrics(SM_CYSMICON);
        let h = LoadImageW(h_inst, 1 as *const u16, IMAGE_ICON, cx, cy, 0);
        if !h.is_null() {
            return h as HICON;
        }
    }
    fallback
}

fn main() {
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = exe_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let config_path = exe_dir.join("config.ini");
    let initial_proxy = load_config(&config_path);
    let proxy_addr = Arc::new(RwLock::new(initial_proxy));

    let engine = match ProxyEngine::new(&exe_dir, proxy_addr.clone()) {
        Ok(e) => e,
        Err(msg) => {
            show_error_box(&msg);
            return;
        }
    };

    let h_inst = unsafe { GetModuleHandleW(ptr::null()) };
    let app_icon = load_app_icon(h_inst);
    let app_icon_sm = load_small_app_icon(h_inst, app_icon);
    let bg_brush = unsafe { CreateSolidBrush(0x00221F1E) }; // RGB(30, 31, 34)
    let font_face = to_wide("Segoe UI");
    let font_normal = unsafe {
        CreateFontW(
            -13, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32, CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32,
            (DEFAULT_PITCH | FF_SWISS) as u32, font_face.as_ptr(),
        )
    };
    let font_bold = unsafe {
        CreateFontW(
            -14, 0, 0, 0, FW_SEMIBOLD as i32, 0, 0, 0, DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32, CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32,
            (DEFAULT_PITCH | FF_SWISS) as u32, font_face.as_ptr(),
        )
    };

    let _ = APP.set(AppState {
        config_path,
        proxy_addr,
        engine,
        app_icon_sm,
        bg_brush,
        font_normal,
        font_bold,
        h_tray: ptr::null_mut(),
        h_main: ptr::null_mut(),
        h_status: ptr::null_mut(),
        h_edit_port: ptr::null_mut(),
        h_procs: ptr::null_mut(),
        h_tunnels: ptr::null_mut(),
        h_traffic: ptr::null_mut(),
        h_perm_lbl: ptr::null_mut(),
        h_perm_mic: ptr::null_mut(),
        h_perm_cam: ptr::null_mut(),
        discord_seen: AtomicBool::new(false),
        zero_ticks: AtomicU8::new(0),
        wait_ticks: AtomicU8::new(0),
        visible: AtomicBool::new(false),
        tray_added: AtomicBool::new(false),
        auto_hide_completed: AtomicBool::new(false),
        perm_hold_auto_hide: AtomicBool::new(false),
        last_perm: RwLock::new(PermissionReport::empty()),
        last_alert_sig: RwLock::new(None),
        tray_tip: RwLock::new(WINDOW_TITLE.to_string()),
    });

    unsafe {
        let tray_cls_name = to_wide("DiscordSocksLauncherTrayHost");
        let tray_wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: h_inst,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: tray_cls_name.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        RegisterClassExW(&tray_wc);

        let tray_title = to_wide("");
        let tray_hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            tray_cls_name.as_ptr(),
            tray_title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );
        if tray_hwnd.is_null() {
            show_error_box(&format!("创建托盘宿主窗口失败: {}", GetLastError()));
            return;
        }

        let wm_tb = RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr());
        if wm_tb != 0 {
            WM_TASKBAR_CREATED.store(wm_tb, Ordering::Release);
            // 提权窗口必须显式放行 Medium IL 的 TaskbarCreated 广播
            ChangeWindowMessageFilterEx(tray_hwnd, wm_tb, MSGFLT_ALLOW, ptr::null_mut());
        }

        let cls_name = to_wide("DiscordSocksLauncherWnd");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: h_inst,
            hIcon: app_icon,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: bg_brush,
            lpszMenuName: ptr::null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: app_icon_sm,
        };
        RegisterClassExW(&wc);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 448,
            bottom: 308,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);

        let title = to_wide(WINDOW_TITLE);
        let hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            cls_name.as_ptr(),
            title.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            tray_hwnd,
            ptr::null_mut(),
            h_inst,
            ptr::null(),
        );

        if hwnd.is_null() {
            DestroyWindow(tray_hwnd);
            show_error_box(&format!("创建主窗口失败: {}", GetLastError()));
            return;
        }

        let app_mut = APP.get().unwrap() as *const AppState as *mut AppState;
        (*app_mut).h_tray = tray_hwnd;
        (*app_mut).h_main = hwnd;

        add_tray_icon();

        // 启动时先展示状态面板，待 Discord 托盘图标就绪后自动隐藏到托盘
        show_window(hwnd);
        UpdateWindow(hwnd);

        let hwnd_raw = hwnd as usize;
        thread::spawn(move || startup_coordinator(hwnd_raw as HWND));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn startup_coordinator(hwnd: HWND) {
    let app = APP.get().unwrap();

    if !ProxyEngine::is_proxy_process_running() {
        START_PHASE.store(0, Ordering::Release);
        update_tray_tip("等待代理软件 (v2rayN) 启动...");

        while !SKIP_WAIT_FLAG.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(500));
            if ProxyEngine::is_proxy_process_running() {
                START_PHASE.store(1, Ordering::Release);
                update_tray_tip("检测到代理进程，等待 2 秒初始化...");
                for _ in 0..4 {
                    if SKIP_WAIT_FLAG.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                break;
            }
        }
    }

    match app.engine.start() {
        Ok(()) => {
            START_PHASE.store(2, Ordering::Release);
            update_tray_tip("正在启动 Discord...");
            app.engine.launch_discord(hwnd);

            let start_wait = Instant::now();
            while start_wait.elapsed() < Duration::from_secs(30) {
                if app.auto_hide_completed.load(Ordering::Acquire) {
                    break;
                }
                let tray_ready = app.engine.is_discord_tray_ready();
                let hide_done = app.engine.initial_hide_done.load(Ordering::Acquire);
                if tray_ready && hide_done {
                    thread::sleep(Duration::from_millis(200));
                    break;
                }
                // 仅非 Phoenix（旧版 Electron 无固定 IconGuid）才走 4 秒 + 流量兜底
                if !app.engine.launched_phoenix.load(Ordering::Acquire)
                    && start_wait.elapsed() >= Duration::from_secs(4)
                    && hide_done
                    && app.engine.relay.rx_bytes.load(Ordering::Relaxed) > 0
                {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }

            START_PHASE.store(3, Ordering::Release);
            let perm = app.engine.check_discord_permissions();
            *app.last_perm.write().unwrap() = perm;

            if perm.has_issue() {
                app.perm_hold_auto_hide.store(true, Ordering::Release);
                *app.last_alert_sig.write().unwrap() =
                    Some((perm.media_pid, perm.mic, perm.cam));
                update_tray_tip("提醒: Discord 麦克风/摄像头权限未开启");
                unsafe {
                    PostMessageW(hwnd, WM_PERM_ALERT, 0, 0);
                }
            } else {
                let proxy = app.engine.relay.current_proxy();
                update_tray_tip(&format!("Discord 代理运行中 ({proxy})"));
                unsafe {
                    PostMessageW(hwnd, WM_AUTO_HIDE, 0, 0);
                }
            }
        }
        Err(err) => {
            let leaked: &'static str = Box::leak(err.into_boxed_str());
            unsafe {
                PostMessageW(
                    hwnd,
                    WM_STARTUP_ERR,
                    leaked.as_ptr() as WPARAM,
                    leaked.len() as LPARAM,
                );
            }
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_LBUTTONDBLCLK {
                let app = APP.get().unwrap();
                if !app.h_main.is_null() {
                    if app.visible.load(Ordering::Acquire) {
                        hide_window(app.h_main);
                    } else {
                        show_window(app.h_main);
                    }
                }
            } else if event == WM_RBUTTONUP {
                show_tray_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            let app = APP.get().unwrap();
            if !app.h_main.is_null() {
                PostMessageW(app.h_main, WM_COMMAND, wparam, lparam);
            }
            0
        }
        _ => {
            let wm_tb = WM_TASKBAR_CREATED.load(Ordering::Acquire);
            if wm_tb != 0 && msg == wm_tb {
                if let Some(app) = APP.get() {
                    app.tray_added.store(false, Ordering::Release);
                }
                add_tray_icon();
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            build_ui(hwnd);
            SetTimer(hwnd, TIMER_WATCHDOG, 2000, None);
            0
        }
        WM_STARTUP_ERR => {
            let ptr = wparam as *const u8;
            let len = lparam as usize;
            let s = std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr, len));
            show_error_box(s);
            shutdown_app(hwnd);
            0
        }
        WM_AUTO_HIDE => {
            let app = APP.get().unwrap();
            if !app.perm_hold_auto_hide.load(Ordering::Acquire)
                && !app.auto_hide_completed.load(Ordering::Acquire)
                && app.visible.load(Ordering::Acquire)
            {
                // 先刷新界面展示绿色“正常”状态，停留 1 秒后再自动收进托盘
                refresh_ui_labels();
                SetTimer(hwnd, TIMER_PERM_HIDE, 1000, None);
            }
            0
        }
        WM_PERM_ALERT => {
            let app = APP.get().unwrap();
            if !app.visible.load(Ordering::Acquire) {
                show_window(hwnd);
            } else {
                refresh_ui_labels();
            }
            0
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORDLG => {
            let app = APP.get().unwrap();
            let hdc = wparam as HDC;
            let ctrl = lparam as HWND;
            let text_color = if ctrl == app.h_perm_mic {
                let perm = *app.last_perm.read().unwrap();
                cap_status_color(perm.mic_checked, perm.mic)
            } else if ctrl == app.h_perm_cam {
                let perm = *app.last_perm.read().unwrap();
                cap_status_color(perm.cam_checked, perm.cam)
            } else {
                0x00E1DEDB
            };
            SetTextColor(hdc, text_color);
            SetBkColor(hdc, 0x00221F1E);
            app.bg_brush as isize
        }
        WM_TIMER => {
            let app = APP.get().unwrap();
            if wparam == TIMER_WATCHDOG {
                if !app.tray_added.load(Ordering::Acquire) {
                    add_tray_icon();
                }
                let phase = START_PHASE.load(Ordering::Acquire);
                if phase >= 3 {
                    let perm = app.engine.check_discord_permissions();
                    *app.last_perm.write().unwrap() = perm;
                    if perm.has_issue() {
                        KillTimer(hwnd, TIMER_PERM_HIDE);
                        let sig = (perm.media_pid, perm.mic, perm.cam);
                        let mut prev_sig = app.last_alert_sig.write().unwrap();
                        if *prev_sig != Some(sig) {
                            *prev_sig = Some(sig);
                            drop(prev_sig);
                            update_tray_tip("提醒: Discord 麦克风/摄像头权限未开启");
                            if !app.visible.load(Ordering::Acquire) {
                                show_window(hwnd);
                            } else {
                                refresh_ui_labels();
                            }
                        } else if app.visible.load(Ordering::Acquire) {
                            refresh_ui_labels();
                        }
                    } else if perm.is_all_allowed() {
                        *app.last_alert_sig.write().unwrap() = None;
                        if app.visible.load(Ordering::Acquire) {
                            refresh_ui_labels();
                        }
                        if app.perm_hold_auto_hide.swap(false, Ordering::AcqRel) {
                            let proxy = app.engine.relay.current_proxy();
                            update_tray_tip(&format!("Discord 代理运行中 ({proxy})"));
                            if !app.auto_hide_completed.load(Ordering::Acquire)
                                && app.visible.load(Ordering::Acquire)
                            {
                                // 停留 1.2 秒展示“全绿正常”状态后再自动隐藏
                                SetTimer(hwnd, TIMER_PERM_HIDE, 1200, None);
                            }
                        }
                    }
                }
                if phase >= 2 {
                    let procs = app.engine.count_active_discord_processes();
                    if procs > 0 {
                        app.discord_seen.store(true, Ordering::Release);
                        app.zero_ticks.store(0, Ordering::Release);
                    } else if app.discord_seen.load(Ordering::Acquire) {
                        let z = app.zero_ticks.fetch_add(1, Ordering::AcqRel) + 1;
                        if z >= 3 {
                            shutdown_app(hwnd);
                        }
                    } else {
                        let w = app.wait_ticks.fetch_add(1, Ordering::AcqRel) + 1;
                        if w >= 23 {
                            shutdown_app(hwnd);
                        }
                    }
                }
            } else if wparam == TIMER_UI {
                refresh_ui_labels();
            } else if wparam == TIMER_PERM_HIDE {
                KillTimer(hwnd, TIMER_PERM_HIDE);
                if !app.perm_hold_auto_hide.load(Ordering::Acquire)
                    && !app.auto_hide_completed.swap(true, Ordering::AcqRel)
                    && app.visible.load(Ordering::Acquire)
                {
                    hide_window(hwnd);
                }
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let app = APP.get().unwrap();
            match id {
                ID_BTN_SAVE => {
                    let mut buf = [0u16; 16];
                    let len = GetWindowTextW(app.h_edit_port, buf.as_mut_ptr(), buf.len() as i32);
                    let input = String::from_utf16_lossy(&buf[..len.max(0) as usize]);
                    if let Some(new_port) = parse_port_input(&input) {
                        let new_addr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), new_port);
                        *app.proxy_addr.write().unwrap() = new_addr;
                        save_config(&app.config_path, new_port);
                        app.engine.relay.reset_udp_sessions();
                        set_text(app.h_edit_port, &new_port.to_string());
                        update_tray_tip(&format!("Discord 代理运行中 ({new_addr})"));
                        refresh_ui_labels();
                    } else {
                        show_error_box("端口号无效，请输入 1 到 65535 之间的整数（例如 7890）。");
                    }
                }
                ID_BTN_LAUNCH | ID_MENU_LAUNCH => {
                    SKIP_WAIT_FLAG.store(true, Ordering::Release);
                    if START_PHASE.load(Ordering::Acquire) >= 2 {
                        app.engine.launch_discord(hwnd);
                    }
                }
                ID_BTN_PERM_MIC => open_privacy_settings(hwnd, "ms-settings:privacy-microphone"),
                ID_BTN_PERM_CAM => open_privacy_settings(hwnd, "ms-settings:privacy-webcam"),
                ID_BTN_HIDE => hide_window(hwnd),
                ID_BTN_EXIT | ID_MENU_EXIT => shutdown_app(hwnd),
                ID_MENU_SHOW => show_window(hwnd),
                _ => {}
            }
            0
        }
        WM_SYSCOMMAND => {
            if (wparam & 0xFFF0) == SC_MINIMIZE as usize {
                hide_window(hwnd);
                0
            } else {
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
        WM_CLOSE => {
            hide_window(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn build_ui(hwnd: HWND) {
    let app = APP.get().unwrap();
    let h_inst = GetModuleHandleW(ptr::null());
    let static_cls = to_wide("STATIC");
    let edit_cls = to_wide("EDIT");
    let btn_cls = to_wide("BUTTON");

    let h_title = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide(HEADER_TITLE).as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 18, 14, 412, 22, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_title, WM_SETFONT, app.font_bold as usize, 1);

    let h_status = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("状态: 正在检测代理进程...").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 18, 44, 412, 20, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_status, WM_SETFONT, app.font_normal as usize, 1);

    let h_lbl_proxy = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("本地代理端口: 127.0.0.1 :").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE, 18, 73, 186, 24, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_lbl_proxy, WM_SETFONT, app.font_normal as usize, 1);

    let cur_port = app.engine.relay.current_proxy().port().to_string();
    let h_edit = CreateWindowExW(
        0, edit_cls.as_ptr(), to_wide(&cur_port).as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_NUMBER | ES_CENTER,
        208, 73, 76, 24, hwnd, ID_EDIT_PORT as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_edit, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_save = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("保存端口并应用").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_DEFPUSHBUTTON as u32),
        294, 72, 136, 26, hwnd, ID_BTN_SAVE as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_save, WM_SETFONT, app.font_normal as usize, 1);

    let h_procs = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("活跃 Discord 进程: 检测中...").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 18, 110, 412, 20, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_procs, WM_SETFONT, app.font_normal as usize, 1);

    let h_tunnels = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("活跃隧道: TCP 0 | UDP 0").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 18, 136, 412, 20, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_tunnels, WM_SETFONT, app.font_normal as usize, 1);

    let h_traffic = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("累计转发: 上传 0 KB | 下载 0 KB").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 18, 162, 412, 20, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_traffic, WM_SETFONT, app.font_normal as usize, 1);

    let h_perm_lbl = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("系统权限:").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE, 18, 188, 68, 22, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_perm_lbl, WM_SETFONT, app.font_normal as usize, 1);

    let h_perm_mic = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("麦克风 检测中").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE, 88, 188, 162, 22, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_perm_mic, WM_SETFONT, app.font_normal as usize, 1);

    let h_perm_sep = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("|").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE, 252, 188, 10, 22, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_perm_sep, WM_SETFONT, app.font_normal as usize, 1);

    let h_perm_cam = CreateWindowExW(
        0, static_cls.as_ptr(), to_wide("摄像头 检测中").as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE, 264, 188, 166, 22, hwnd, ptr::null_mut(), h_inst, ptr::null(),
    );
    SendMessageW(h_perm_cam, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_mic = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("打开麦克风权限设置").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        18, 216, 201, 26, hwnd, ID_BTN_PERM_MIC as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_mic, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_cam = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("打开摄像头权限设置").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        229, 216, 201, 26, hwnd, ID_BTN_PERM_CAM as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_cam, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_launch = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("跳过等待/启动").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        18, 258, 114, 30, hwnd, ID_BTN_LAUNCH as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_launch, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_hide = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("隐藏到托盘").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        142, 258, 98, 30, hwnd, ID_BTN_HIDE as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_hide, WM_SETFONT, app.font_normal as usize, 1);

    let h_btn_exit = CreateWindowExW(
        0, btn_cls.as_ptr(), to_wide("退出 Discord 并卸载驱动").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        250, 258, 180, 30, hwnd, ID_BTN_EXIT as HMENU, h_inst, ptr::null(),
    );
    SendMessageW(h_btn_exit, WM_SETFONT, app.font_normal as usize, 1);

    let app_mut = APP.get().unwrap() as *const AppState as *mut AppState;
    (*app_mut).h_status = h_status;
    (*app_mut).h_edit_port = h_edit;
    (*app_mut).h_procs = h_procs;
    (*app_mut).h_tunnels = h_tunnels;
    (*app_mut).h_traffic = h_traffic;
    (*app_mut).h_perm_lbl = h_perm_lbl;
    (*app_mut).h_perm_mic = h_perm_mic;
    (*app_mut).h_perm_cam = h_perm_cam;
}

fn cap_status_color(checked: bool, status: CapStatus) -> u32 {
    if !checked || status == CapStatus::Unknown {
        0x004DC4FF // RGB(255, 196, 77) 检测中 -> 黄色
    } else if status == CapStatus::Allowed {
        0x0087F257 // RGB(87, 242, 135) 正常 -> 绿色
    } else {
        0x006B6BFF // RGB(255, 107, 107) 被禁止 -> 红色
    }
}

unsafe fn open_privacy_settings(hwnd: HWND, uri: &str) {
    ShellExecuteW(
        hwnd,
        to_wide("open").as_ptr(),
        to_wide(uri).as_ptr(),
        ptr::null(),
        ptr::null(),
        SW_SHOWNORMAL,
    );
}

unsafe fn refresh_ui_labels() {
    let app = APP.get().unwrap();
    if !app.visible.load(Ordering::Acquire) {
        return;
    }

    let status_text = match START_PHASE.load(Ordering::Acquire) {
        0 => "状态: 等待代理进程 (v2rayN / xray) 启动...".to_string(),
        1 => "状态: 已发现代理进程，等待 2 秒初始化...".to_string(),
        2 => "状态: 正在启动 Discord...".to_string(),
        _ => format!("状态: 驱动已挂载 (本地 NAT 端口: {})", app.engine.relay.local_tcp_port),
    };
    set_text(app.h_status, &status_text);

    let procs = app.engine.count_active_discord_processes();
    set_text(app.h_procs, &format!("活跃 Discord 进程: {procs} 个 (退出后自动卸载终止)"));

    let tcp = app.engine.relay.active_tcp.load(Ordering::Relaxed);
    let udp = app.engine.relay.active_udp_count();
    set_text(app.h_tunnels, &format!("活跃隧道: TCP {tcp} | UDP {udp}"));

    let tx = format_bytes(app.engine.relay.tx_bytes.load(Ordering::Relaxed));
    let rx = format_bytes(app.engine.relay.rx_bytes.load(Ordering::Relaxed));
    set_text(app.h_traffic, &format!("累计转发: 上传 {tx} | 下载 {rx}"));

    let perm = *app.last_perm.read().unwrap();
    let lbl_text = if perm.media_checked && perm.has_denied() {
        "语音权限:"
    } else {
        "系统权限:"
    };
    let mic_text = if !perm.mic_checked {
        "麦克风 检测中".to_string()
    } else {
        format!("麦克风 {}", perm.mic.label())
    };
    let cam_text = if !perm.cam_checked {
        "摄像头 检测中".to_string()
    } else {
        format!("摄像头 {}", perm.cam.label())
    };
    set_text(app.h_perm_lbl, lbl_text);
    set_text(app.h_perm_mic, &mic_text);
    set_text(app.h_perm_cam, &cam_text);
    InvalidateRect(app.h_perm_lbl, ptr::null(), 1);
    InvalidateRect(app.h_perm_mic, ptr::null(), 1);
    InvalidateRect(app.h_perm_cam, ptr::null(), 1);
}

fn format_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.2} MB", b as f64 / (1024.0 * 1024.0))
    }
}

unsafe fn set_text(hwnd: HWND, s: &str) {
    let w = to_wide(s);
    SetWindowTextW(hwnd, w.as_ptr());
}

unsafe fn show_window(hwnd: HWND) {
    let app = APP.get().unwrap();
    app.visible.store(true, Ordering::Release);
    if IsWindowVisible(hwnd) == 0 {
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = (ex & !(WS_EX_TOOLWINDOW as isize)) | (WS_EX_APPWINDOW as isize);
        if new_ex != ex {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
    ShowWindow(hwnd, SW_SHOW);
    ShowWindow(hwnd, SW_RESTORE);
    SetForegroundWindow(hwnd);
    refresh_ui_labels();
    SetTimer(hwnd, TIMER_UI, 500, None);
}

unsafe fn hide_window(hwnd: HWND) {
    let app = APP.get().unwrap();
    app.auto_hide_completed.store(true, Ordering::Release);
    app.visible.store(false, Ordering::Release);
    KillTimer(hwnd, TIMER_UI);
    KillTimer(hwnd, TIMER_PERM_HIDE);
    ShowWindow(hwnd, SW_HIDE);
    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    let new_ex = (ex & !(WS_EX_APPWINDOW as isize)) | (WS_EX_TOOLWINDOW as isize);
    if new_ex != ex {
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

fn fill_tray_tip(nid: &mut NOTIFYICONDATAW, text: &str) {
    let tip = to_wide(text);
    let max_chars = nid.szTip.len().saturating_sub(1);
    let copy_len = tip.len().saturating_sub(1).min(max_chars);
    nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
    nid.szTip[copy_len] = 0;
}

unsafe fn add_tray_icon() -> bool {
    let app = APP.get().unwrap();
    if app.h_tray.is_null() {
        return false;
    }
    let tip_text = app.tray_tip.read().unwrap().clone();
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = app.h_tray;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = app.app_icon_sm;
    fill_tray_tip(&mut nid, &tip_text);
    let ok = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
    app.tray_added.store(ok, Ordering::Release);
    ok
}

fn update_tray_tip(tip_text: &str) {
    let Some(app) = APP.get() else {
        return;
    };
    *app.tray_tip.write().unwrap() = tip_text.to_string();
    if app.h_tray.is_null() {
        return;
    }

    unsafe {
        if !app.tray_added.load(Ordering::Acquire) {
            add_tray_icon();
            return;
        }
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = app.h_tray;
        nid.uID = 1;
        nid.uFlags = NIF_TIP;
        fill_tray_tip(&mut nid, tip_text);
        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            app.tray_added.store(false, Ordering::Release);
            add_tray_icon();
        }
    }
}

unsafe fn show_tray_menu(tray_hwnd: HWND) {
    let menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_MENU_SHOW, to_wide("显示状态面板").as_ptr());
    AppendMenuW(menu, MF_STRING, ID_MENU_LAUNCH, to_wide("跳过等待 / 启动 Discord").as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    AppendMenuW(menu, MF_STRING, ID_MENU_EXIT, to_wide("退出 Discord 并卸载驱动").as_ptr());

    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(tray_hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, tray_hwnd, ptr::null());
    PostMessageW(tray_hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

unsafe fn shutdown_app(hwnd: HWND) {
    let tray_hwnd = if let Some(app) = APP.get() {
        app.engine.stop();
        app.engine.terminate_discord();
        app.h_tray
    } else {
        ptr::null_mut()
    };
    KillTimer(hwnd, TIMER_WATCHDOG);
    KillTimer(hwnd, TIMER_UI);
    KillTimer(hwnd, TIMER_PERM_HIDE);
    if !tray_hwnd.is_null() {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = tray_hwnd;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        DestroyWindow(tray_hwnd);
    }
    DestroyWindow(hwnd);
}

fn show_error_box(msg: &str) {
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            to_wide(msg).as_ptr(),
            to_wide("Discord 代理启动器").as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}