# DiscordSocksLauncher v2.2.0

**DiscordSocksLauncher** 是一个使用 Rust 编写的轻量级 Discord 启动器，用于在**不开启系统全局代理、不启用虚拟网卡（TUN）模式**的前提下，通过 WinDivert 内核级网络过滤驱动，将 Discord 客户端（完整支持 **Discord 新版 Rust 客户端 Project Phoenix `phoenix-*`** 及旧版 Electron `Update.exe` / `app-*`，覆盖文字聊天、语音通话及屏幕共享推流）的所有出站网络流量透明重定向至本地 SOCKS5 代理端口。

---

## 工作原理

许多 PC 联机游戏在使用系统代理或全局 TUN 虚拟网卡时，容易出现游戏流量被误代理、NAT 类型受限或额外延迟抖动。本工具采用**按进程精确分流**机制解决这一痛点：

1. **可视化启动与精准自动收起**：运行启动器后，程序先展示状态面板，静默等待本地代理客户端（如 `v2rayN`、`xray`、`sing-box`）就绪，随后挂载 `WinDivert64.sys` 过滤驱动并优先以数值版本顺序通过 Explorer Shell Token 降权（普通用户权限 Medium IL）启动最新的 `phoenix-*\Discord.exe`（兼容旧版 `Update.exe` / `app-*`）。针对新版 Phoenix 的窗口与 GPUI 渲染生命周期，启动器会等待其主窗口完成首帧呈递（`DWMWA_CLOAKED == 0`）且通过 Windows Shell 接口（`Shell_NotifyIconGetRect` + `IconGuid`）确认 Discord 托盘图标真正上栏后，再触发原生 `WM_CLOSE` 收进托盘并自动收起启动器面板，消除 Windows 11 开机冷启动透明框残留。当检测到 Discord 核心进程完全退出后，启动器会在数秒内自动卸载内核驱动并退出自身，不在后台无效驻留。
2. **进程树级透明接管**：驱动层仅捕获公网出站数据包，用户态引擎通过查询系统 TCP/UDP 端口表，识别归属于 `%LocalAppData%\Discord\` 整棵目录树（含主程序 `Discord.exe`、新版独立音视频进程 `discord_media.exe` 及各子模块）以及更新引导程序 `updater_bootstrap.exe` 的网络连接，将其透明转发至本地 `127.0.0.1` 的 SOCKS5 端口（默认 `7890`）。
3. **非目标流量零干扰**：所有非 Discord 进程（如联机游戏本体、浏览器、系统更新）的出站数据包在用户态识别端口归属后直接原样放行，不经过本地 SOCKS5 代理中转，保持物理网卡原始路由与最低延迟。

---

## 核心特性

* **全面适配 Discord 新版 Rust 客户端（Project Phoenix）**：优先按数字版本号定位最新的 `phoenix-*` 客户端并兼容旧版 Electron；自动接管独立音视频进程 `discord_media.exe` 与更新程序 `updater_bootstrap.exe`；退出看门狗仅盯核心进程（`Discord.exe`、`updater_bootstrap.exe`、`Update.exe`），避免辅助进程残留阻断自动卸载退出。
* **极低资源占用**：原生二进制程序，无运行时虚拟机依赖，运行期间独占物理内存极低；状态面板隐藏期间自动停止 UI 刷新定时器，零后台轮询开销。
* **精准托盘就绪收起与开机自启兼容**：启动时面板实时反馈“等待代理 -> 正在启动 Discord”状态，待 Discord 图标真正出现在托盘后自动隐藏（兼容 Win11 `^` 隐藏图标折叠区）；针对计划任务开机自启场景，监听 `TaskbarCreated` 并通过 `ChangeWindowMessageFilterEx` 放行 UIPI 广播，配合 `NIM_ADD` 自动重试机制确保托盘图标稳定显示。
* **Windows 11 麦克风 / 摄像头权限自动巡检**：每次启动及运行期间通过 Windows 官方 WinRT `AppCapability` 只读接口检查 `Discord.exe` 与 `discord_media.exe` 的麦克风/摄像头系统授权状态（零内存读取、零系统篡改）；两项权限分别以红/黄/绿三色独立显示（被禁止红色、检测中黄色、正常绿色），正常启动或恢复授权后先亮绿展示约 1 秒再自动收进托盘，若发现权限被收回/未授权则暂停自动收起，并提供直达 `ms-settings:privacy-microphone` 与 `ms-settings:privacy-webcam` 的快捷按钮。
* **无透明幽灵框与降权启动**：不向新版 Phoenix 传入会触发透明残影的 `--start-minimized`，而是经 `explorer.exe` Token 降权以普通权限（Medium IL）启动 `Discord.exe`（规避 High IL 与桌面合成器/托盘的 UIPI 隔离，同时正常支持文件拖拽与全局快捷键），待窗口解除 DWM Cloak 且托盘上栏后通过 `WM_CLOSE`（读取 `%APPDATA%\discord\settings.json` 中的 `MINIMIZE_TO_TRAY`，未开启时回退 `SW_HIDE`）由 Phoenix 原生收进托盘，彻底消除 Windows 11 开机冷启动透明框并确保单击托盘正常恢复界面。
* **端口热切换与持久化**：内置 Win32 原生设置面板（优化单行端口显示与对称布局），支持运行期间随时修改本地 SOCKS5 端口号（自动保存至同目录 `config.ini`），保存后立即生效，无需重启 Discord。
* **图标嵌入与洁净卸载**：编译期自动查找项目根目录或本地 `%LocalAppData%\Discord\` 中的多尺寸 `app.ico` 嵌入 EXE，在资源管理器、任务栏、标题栏及系统托盘均清晰显示（未纳入仓库以免包含第三方二进制资源）；退出时先释放所有设备句柄再静默执行 `sc.exe stop WinDivert`，彻底清除内核驻留。

---

## 使用方法

### 0. 下载 WinDivert

本仓库仅托管启动器本体源码，不包含第三方内核驱动二进制文件。使用前请先从官方渠道获取具备合法数字签名的 WinDivert 运行库：

1. 前往 WinDivert 官方网站（[https://reqrypt.org/windivert.html](https://reqrypt.org/windivert.html)）或 GitHub Releases 页面，下载最新的 **WinDivert 2.2.2** 官方压缩包（`WinDivert-2.2.2-A.zip`）。
2. 解压压缩包后，进入其中的 **`x64`** 子目录（切勿使用 `x86` 32 位版本），提取以下两个核心文件：
   * `WinDivert.dll`（用户态调用库）
   * `WinDivert64.sys`（64 位内核过滤驱动）
3. **签名核对**：右键点击 `WinDivert64.sys` → **属性** → **数字签名**，确认包含有效的微软交叉签名/WHQL 签名，以确保能够正常通过 Windows 驱动强制签名校验及主流游戏反作弊内核检查。

### 1. 文件准备
将以下三个文件放置在同一**固定文件夹**中（运行过程中请勿移动或删除驱动文件）：
* `DiscordSocksLauncher.exe`
* `WinDivert.dll`
* `WinDivert64.sys`

### 2. 日常运行与托盘控制
* **直接启动**：双击运行 `DiscordSocksLauncher.exe`（需管理员权限以加载网络过滤驱动）。程序会展示启动状态面板，等待代理软件就绪后自动启动并隐藏 Discord，待 Discord 托盘图标就绪后自动收进系统托盘。
* **托盘菜单**：右键点击或双击系统托盘区的启动器图标，可执行以下操作：
  * **显示状态面板**：查看活跃进程/隧道/流量统计，或热修改转发目标的本地 SOCKS5 端口（默认 `7890`）。
  * **跳过等待 / 启动 Discord**：立即跳过代理进程等待并启动 Discord。
  * **退出 Discord 并卸载驱动**：一键关闭所有 Discord 进程、停止 `WinDivert` 内核驱动服务并退出启动器。

### 3. 配置开机静默自启（推荐）
由于程序需要管理员权限加载驱动，Windows 会拦截传统“启动”文件夹中的提权快捷方式，请使用**任务计划程序**实现无 UAC 弹窗开机自启：
1. 按 `Win + R` 输入 `taskschd.msc` 打开任务计划程序，点击右侧 **创建任务...**。
2. 在 **常规** 选项卡中填写名称，并勾选 **使用最高权限运行**。
3. 在 **触发器** 选项卡中新建触发器，选择 **登录时**。
4. 在 **操作** 选项卡中新建操作，选择 **启动程序**，浏览选中 `DiscordSocksLauncher.exe`，并在 **起始于** 中填入该程序所在的文件夹路径。
5. 在 **设置** 选项卡中取消勾选 **如果任务运行时间超过以下时间，停止任务**，保存即可。

---

## 反作弊兼容性说明

本工具仅执行纯网络端口分流，**不读取或修改任何游戏进程内存、不向游戏目录注入任何 DLL，也不篡改或延迟游戏数据包**。

* **已验证放行**：在《皇牌空战 8》（使用 EasyAntiCheat）与《战地 1》（使用 EA Javelin Anticheat）实测中，本程序及`WinDivert64.sys` 合法数字签名驱动均可正常通过内核校验并与游戏同时运行。
* **严格策略游戏处理**：部分强竞技游戏（如《Fortnite》《VALORANT》等）的反作弊策略会全局禁止任何第三方网络过滤驱动驻留。游玩此类游戏前，只需右键托盘点击 **退出 Discord 并卸载驱动** 即可即时释放内核驱动，不会触发账号封禁。

## 免责声明

本工具仅针对 Discord，**不读取、不修改、不注入任何游戏进程内存**。<br>
本项目代码完全由 Google Antigravity 构建，本人一行代码也没写，如果给你 OS 干炸了或者游戏封号了请详询 Google。<br>
本人职业不是开发，不会经常维护 github 项目，所以如果您有 PR 的需求，请自行 fork 之后发布，感谢您对本项目感兴趣。<br>
本项目不得用于任何商业用途。
