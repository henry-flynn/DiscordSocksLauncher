# DiscordSocksLauncher v2.2.0 技术交接文档 (HANDOVER)

## 1. 项目概述与运行架构

- **项目名称**：`DiscordSocksLauncher`
- **当前版本**：`v2.2.0`（Rust 2021 Edition）
- **目标平台**：Windows 10 / 11 x64（依赖 `WinDivert 2.2.2` x64 驱动及 `requireAdministrator` 清单）
- **核心依赖**：
  - `tokio = "1"`（2 线程多线程运行时，仅启用 `rt-multi-thread`, `net`, `io-util`, `sync`, `time`, `macros`）
  - `windows-sys = "0.59"`（纯 Win32 API 构建 UI、托盘、进程/表查询、注册表及窗口控制，无第三方 GUI 框架）
- **产物特征**：Release 构建启用 `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`；编译期通过 `build.rs` 调用 Windows SDK `rc.exe` 内嵌多尺寸 `app.ico` 与 `app.manifest`，最终单文件可执行程序约 `738 KB`。

---

## 2. 仓库目录与核心模块

```text
DiscordSocksLauncher/
├── .github/workflows/build.yml  # Tag v* 自动构建并发布 Release 工作流
├── app.manifest                 # UAC 提权清单 (2.2.0.0, requireAdministrator)
├── build.rs                     # 嵌入 manifest 与本地 app.ico（优先项目根目录，回退本地 Discord）
├── Cargo.toml / Cargo.lock      # v2.2.0 依赖与 Release 优化配置
├── README.md                    # 用户使用与兼容性说明
├── HANDOVER.md                  # 本技术交接文档
└── src/
    ├── main.rs                  # Win32 界面、托盘管理、启动协调器、看门狗、config.ini 读写
    ├── engine.rs                # WinDivert FLOW/NETWORK 双线程引擎、Phoenix 适配、窗口隐藏与托盘探测
    ├── relay.rs                 # Tokio 异步 SOCKS5 TCP NAT 中继与 UDP Associate 会话池
    └── windivert.rs             # LoadLibraryW 动态加载 WinDivert.dll 及地址位域封装
```

### 各模块职责速览

1. **[src/windivert.rs](src/windivert.rs)**
   - 运行期从程序同级目录动态加载 `WinDivert.dll`，绑定 `WinDivertOpen` / `Recv` / `Send` / `HelperCalcChecksums` / `Close`。
   - 封装 80 字节 `WinDivertAddress` 的位标志（`event`, `outbound`, `loopback`, `impostor`, `ipv6`）及接口索引、PID、端口读写。

2. **[src/relay.rs](src/relay.rs)**
   - **TCP 透明中继**：监听本机随机空闲端口 `local_tcp_port`；`engine` 将 Discord 的公网 TCP SYN/数据包重定向到此端口，由 `Socks5Relay::handle_tcp_client` 按源端口查 `tcp_nat` 表还原目标 IP/端口后走 SOCKS5 `CONNECT` 双向转发。
   - **UDP 透明中继**：按本地源端口维护 `udp_sessions`（`UDP ASSOCIATE`），将目的端口 `53` 的 DNS 查询透明改写为 `1.1.1.1` 走代理防污染（回包再还原原 DNS IP 骗过系统栈）；回包通过 `WinDivertSend` 以 `outbound=false, impostor=true` 注入入站。含 `30s` 定时器清理超过 `120s` 无活动会话及修改端口时的全量会话重置。

3. **[src/engine.rs](src/engine.rs)**
   - **双层拦截循环**：
     - `flow_loop`（`WINDIVERT_LAYER_FLOW`）：监听 `FLOW_ESTABLISHED` / `FLOW_DELETED` 维护 `port_owner_cache` 并在连接结束时清理 `tcp_nat` 与 `udp_sessions`。
     - `net_loop`（`WINDIVERT_LAYER_NETWORK`）：丢弃 Discord 的 IPv6 出站强制回退 IPv4；对 `local_tcp_port` 回包执行源地址 NAT 还原；对命中 Discord 进程树的外网 IPv4 TCP/UDP 执行接管；其余流量原样 `send` 放行。
   - **进程识别与看门狗解耦**：
     - `is_proxied_discord_path`：匹配整棵 `%LOCALAPPDATA%\Discord\` 目录树（覆盖 `Discord.exe`、`discord_media.exe` 音视频引擎、模块进程等）并额外兜底 `updater_bootstrap.exe`。
     - `is_core_discord_path`：仅匹配核心进程（`discord.exe`、`update.exe`、`updater_bootstrap.exe`），供 `count_active_discord_processes` 判定退出，防止 `DiscordSystemHelper.exe`、`discord_clips.exe` 等辅助进程残留导致启动器无法自动退出；退出时 `terminate_discord` 仍清理全目录树进程。
   - **Phoenix 启动与防透明框隐藏**：
     - `launch_discord` 按数值分段解析版本号（`parse_version_segments`），优先启动最新 `phoenix-*\Discord.exe`（不传 `--start-minimized`），依次回退根目录 `Discord.exe`、旧版 `Update.exe`、最新 `app-*\Discord.exe`。通过 `GetShellWindow()` → `OpenProcessToken` → `DuplicateTokenEx` → `CreateProcessWithTokenW` 降权以普通权限（Medium IL）拉起 Discord（Shell 未就绪或失败时自动回退 `CreateProcessW`）。
     - `watch_and_hide_initial_windows` 在 30 秒窗口期内结合 `dwmapi.dll::DwmGetWindowAttribute(DWMWA_CLOAKED)` 与 `is_discord_tray_ready()`，不在 `Cloak != 0` 首帧未呈现阶段提前干预；待托盘就绪且 `Zed::Window` 解除 Cloak 后，检查 `%APPDATA%\discord\settings.json` 中的 `MINIMIZE_TO_TRAY`（默认开启），优先通过 `PostMessageW(WM_CLOSE)` 让 Phoenix 原生收进托盘，若配置关闭或 1500ms 未隐藏则回退干净 `ShowWindow(SW_HIDE)` + `DwmFlush()`（不再对窗口反复发送 `SWP_FRAMECHANGED`）。
   - **Discord 托盘上栏精准探测**：
     - `is_discord_tray_ready` 读取 `HKCU\Control Panel\NotifyIconSettings` 中 Discord 对应的 `IconGuid`（内置 Phoenix 默认 GUID `{699E423D-73DA-42BA-B94E-881FF8672467}` 兜底），调用 `Shell_NotifyIconGetRect` 查询。实测未上栏返回 `0x80004005`（`< 0`），真正上栏后（含 Win11 折叠托盘区）返回 `S_OK`（`0`）。
   - **WinRT `AppCapability` 权限只读巡检**：
     - `check_discord_permissions` 动态加载 `combase.dll`（`RoInitialize` / `WindowsCreateString` / `WindowsDeleteString` / `RoGetActivationFactory`），调用官方 `IAppCapabilityStatics::CreateWithProcessIdForUser(null, "microphone" | "webcam", pid)` 与 `CheckAccess()`。
     - 通过 `is_media_capable_discord_path` 仅扫描 `Discord.exe` 与 `discord_media.exe`（刻意排除 `Discord Helper (Crash Handler).exe`、`discord_clips.exe` 等非音视频进程以免误报 `UserPromptRequired`），聚合并返回最严峻的 `CapStatus` 与语音进程状态。

4. **[src/main.rs](src/main.rs)**
   - **托盘图标与无 Alt+Tab 残留**：创建独立隐藏 `WS_EX_TOOLWINDOW` 托盘宿主窗口 `DiscordSocksLauncherTrayHost`（`h_tray`）承接托盘图标、右键菜单及 `TaskbarCreated` + `ChangeWindowMessageFilterEx(..., MSGFLT_ALLOW, ...)`，并作为主窗口 `h_main` 的 Owner；主窗口隐藏时通过 `SW_HIDE` + 切换 `WS_EX_TOOLWINDOW`（显示时切回 `WS_EX_APPWINDOW`）彻底退出 Alt+Tab，同时拦截 `WM_SYSCOMMAND (SC_MINIMIZE)` 直接隐藏至托盘。维护 `tray_added` 与 `tray_tip`，在 `TIMER_WATCHDOG` 及 `update_tray_tip` 中自动补发 `NIM_ADD`。
   - **启动展示与一次性自动收起（含权限异常留驻）**：启动时直接显示主面板，经 `startup_coordinator` 等待代理进程（`v2rayn.exe` / `xray.exe` / `sing-box.exe`）就绪并初始化 2 秒后挂载驱动、启动 Discord；确认 `is_discord_tray_ready() && initial_hide_done` 后立即检查 `check_discord_permissions()`：若全为 `Allowed` 则发送 `WM_AUTO_HIDE`，先刷新界面展示全绿 `"正常"` 状态并经 `TIMER_PERM_HIDE` 停留 `1s` 后一次性收进托盘；若发现权限异常则置位 `perm_hold_auto_hide` 并发送 `WM_PERM_ALERT` 留驻面板高亮提醒，用户开启权限后 `TIMER_WATCHDOG` 复检通过时亮绿 `1.2s` 再自动收起。运行期当语音进程 `discord_media.exe` 新启动且权限异常时，按 `(media_pid, mic, cam)` 去重弹回面板提醒一次。
   - **UI 排版与配置**：`AdjustWindowRectEx` 精确设定 `448x308` 客户区，合并单行 `本地代理端口: 127.0.0.1 :`（`SS_CENTERIMAGE`），将权限状态拆分为 `h_perm_mic` / `h_perm_cam` 两个独立 `STATIC` 控件分别渲染红/黄/绿三色状态，全部恢复正常后停留 `1.2s` 展示绿色再自动收起，并新增 `打开麦克风权限设置` / `打开摄像头权限设置`（`ShellExecuteW` 打开 `ms-settings:privacy-microphone` / `webcam`），读写同目录 `config.ini`。

---

## 3. v1.0.0 -> v2.0.0 核心修复与踩坑记录

| 问题 / 需求 | 根因分析 | 解决方案 |
| :--- | :--- | :--- |
| 计划任务开机自启不显示托盘图标 | 计划任务早于 `explorer.exe` 任务栏就绪导致 `NIM_ADD` 静默失败；提权窗口默认被 UIPI 拦截 `TaskbarCreated` | `ChangeWindowMessageFilterEx` 放行 `TaskbarCreated` + `tray_added` 状态追踪 + `TIMER_WATCHDOG` / `update_tray_tip` 自动补发 `NIM_ADD` |
| 适配 Discord 新版 Rust 客户端 (Project Phoenix) | 目录结构变为 `phoenix-<ver>\Discord.exe`，新增独立音视频进程 `discord_media.exe`、更新程序 `updater_bootstrap.exe` 及本地辅助进程 `DiscordSystemHelper.exe` / `discord_clips.exe` | 按数字版本号优先启动 `phoenix-*\Discord.exe`；目录树分流 + `updater_bootstrap.exe` 兜底；看门狗仅统计核心进程避免辅助进程阻止退出 |
| Phoenix 传入 `--start-minimized` 残留透明框 | GPUI / `WS_EX_NOREDIRECTIONBITMAP` 窗口在 `--start-minimized` 下创建空壳；直接 `SW_HIDE` 时 Win11 DWM 激活边框/阴影不即时销毁，点击外部才消失 | 取消 `--start-minimized`，采用 `WM_NCACTIVATE(0)` + `SWP_FRAMECHANGED \| SWP_HIDEWINDOW` + 还原前台窗口焦点清理 DWM 边框，外加 `300ms` 二次复查 |
| 启动面板过早收起（早于 Discord 托盘出现 3-4 秒） | `tray_icon_app` 窗口和首包流量均早于 `Shell_NotifyIconW(NIM_ADD)`；旧版 4 秒流量兜底误触发 Phoenix | 使用官方 `Shell_NotifyIconGetRect` + `IconGuid` 精准探测托盘上栏，并将 4 秒流量兜底限定为仅非 Phoenix 客户端生效 |
| 资源管理器/任务栏不显示程序图标 | CI/沙箱环境本地无 Discord 图标导致 `build.rs` 跳过资源嵌入；小图标未按 `SM_CXSMICON` 加载 | `build.rs` 支持优先从本地 `app.ico` 或 `%LOCALAPPDATA%\Discord\`（含 `phoenix-*` / `app-*`）编译嵌入图标资源并提示缺失告警（`app.ico` 已列入 `.gitignore`）；运行期按系统小图标尺寸加载 `app_icon_sm` |
| 面板“本地代理端口:”文字折行截断 | `86px` 控件宽度小于中文回退字体宽度且整体客户区偏窄 | 客户区扩至 `448x244`（v2.1.0 扩至 `448x308`，内容宽 `412px`），合并为 `186px` 宽 `SS_CENTERIMAGE` 单行标签并对齐全部按钮；标题加入版本号 |

### v2.0.0 -> v2.1.0 新增特性
- **Win11 麦克风 / 摄像头只读权限巡检**：鉴于 Win11 新版将非打包 Win32 逐应用开关迁入 `camsvc` 服务且后台启动隐藏主窗口后用户不易察觉权限被收回，采用动态加载 `combase.dll` 调用官方 `AppCapability::CreateWithProcessIdForUser` + `CheckAccess()` 的方式，对 `Discord.exe` 与进语音后拉起的 `discord_media.exe` 执行联合只读检查；权限异常时面板暂停收起并以红/黄/绿三色提示状态（被禁止红色、检测中黄色、正常绿色），提供 `ms-settings:privacy-microphone` 与 `ms-settings:privacy-webcam` 一键跳转。

### v2.1.0 -> v2.2.0 核心升级（彻底解决 Win11 开机冷启动透明框）
- **Medium IL 降权启动 Discord**：`launch_discord` 通过 `GetShellWindow()` 获取 `explorer.exe` Token 并复制为主 Token，调用 `CreateProcessWithTokenW` 以普通用户权限（Medium IL）拉起 `Discord.exe`（Shell 未就绪或失败时自动回退 `CreateProcessW`），消除 High IL 与桌面合成器/托盘间的 UIPI 隔离，同时修复文件拖拽与全局快捷键。
- **GPUI `DWMWA_CLOAKED` 感知 + 原生 `WM_CLOSE` 收盘**：`watch_and_hide_initial_windows` 动态读取 `DWMWA_CLOAKED`，在首帧未就绪时绝不跨进程强行隐藏或打 `SWP_FRAMECHANGED`；待 `is_discord_tray_ready()` 为真且主窗口 `Cloak == 0` 后等待 `150ms`，按 `%APPDATA%\discord\settings.json` 的 `MINIMIZE_TO_TRAY` 配置优先发送 `PostMessageW(hwnd, WM_CLOSE, 0, 0)` 由 Phoenix 原生收进托盘（超时或配置关闭时回退 `ShowWindow(SW_HIDE)` + `DwmFlush()`），并将冷启动等待上限统一延长至 `30s`。
- **冷启动实测验证**：在 Windows 11 开机自启场景下连续两次重启实测通过，`Zed::Window` 经 `WM_CLOSE` 约 `50ms` 内原生收进托盘，开机全程无透明框残留。
- **修复 Alt+Tab 自身残余窗口**：将托盘图标与右键菜单迁移至独立的隐藏 `WS_EX_TOOLWINDOW` 宿主窗口，主窗口在隐藏时同步切换 `WS_EX_TOOLWINDOW`（显示时恢复 `WS_EX_APPWINDOW`）并拦截 `SC_MINIMIZE` 直接收进托盘，彻底消除 Win11 Alt+Tab 标题残余条目。

---

## 4. 编译、测试与发布指南

### 本地编译（Windows + VS 2022 BuildTools）
```cmd
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" && cargo build --release --offline'
```
产物位于 `target\release\DiscordSocksLauncher.exe`。

### 单元测试说明
`src/engine.rs` 包含版本号分段解析、代理路径匹配、核心进程区分、音视频进程路径与权限状态聚合及 GUID 解析单元测试：
- 普通终端执行编译校验：`cargo test --no-run --offline`
- **完整执行测试**：由于 `build.rs` 为所有链接产物嵌入了 `requireAdministrator` 清单，在非管理员终端直接运行 `cargo test` 会触发 `os error 740`（需要提升权限），请在**管理员终端**中运行 `cargo test`。

### 自动发布流程
`.github/workflows/build.yml` 监听 `v*` 标签推送，自动在 `windows-latest` 上编译 `cargo build --release` 并上传 `target/release/DiscordSocksLauncher.exe` 至 GitHub Release。

---

## 5. v2.2.0 发布就绪状态

- **核心功能验证状态**：WinDivert 进程树分流（含 Project Phoenix `phoenix-*`、`discord_media.exe`、`updater_bootstrap.exe`）、Medium IL 降权启动与冷启动 `DWMWA_CLOAKED` + `WM_CLOSE` 无透明框隐藏、计划任务开机托盘显示（`TaskbarCreated` + UIPI 放行）、内嵌多尺寸 `app.ico`、`Shell_NotifyIconGetRect` + `IconGuid` 精准托盘检测、WinRT `AppCapability` 麦克风/摄像头独立红黄绿三色巡检均已验证通过。
- **发布产物**：`target\release\DiscordSocksLauncher.exe`（`744,448` 字节，0 warnings，已清理临时诊断代码，内嵌 `app.ico`、`requireAdministrator`、`2.2.0.0`）。

