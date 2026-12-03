# WinHunter — Windows 应急响应与内核深度排查工具

WinHunter 是一款参考 PCHunter 能力定位、面向 **Windows 7 SP1 x64 ~ Windows 11 x64** 的原生 C++ Win32 图形化应急响应工具。程序以代码运行效率为首要目标，采用虚拟列表与多线程异步加载，内置测试签名内核驱动（`WinHunterDrv.sys`），编译为单个绿色便携可执行文件 `WinHunter.exe`。内置 **AI 排查助手**：配置您自己的大模型接口（API 地址、Key、模型等）后，以对话方式驱动上述全部采集能力进行排查分析，并可在逐项确认下执行响应处置。

> **合规与隐私声明**：本工具仅用于授权范围内的安全评估与应急响应，除下文第六节的 **AI 排查助手** 外，程序**仅分析本机数据，不联网、不上传任何信息**。AI 排查助手是可选功能：只有在您打开它、配置了自己的模型服务并发送问题之后，模型为排查而调用工具取得的本机信息（进程、网络连接、启动项、日志等）才会发送到**您自己配置的模型接口地址**，此外不联网；不使用该功能时没有任何数据离开本机。内核驱动仅执行只读内核状态检测，不修改/不 Patch 内核代码，兼容 PatchGuard 与 HVCI/VBS 环境。

> **使用与技术文档**：[docs/WinHunter-manual-zh-CN.pdf](docs/WinHunter-manual-zh-CN.pdf)（PDF，含界面截图）——逐页功能说明与风险判定、命令行与自检、内核驱动的启用、技术原理、编译构建与常见问题。

> **下载**：编译好的 `WinHunter.exe`（单个绿色文件，内核驱动 `WinHunterDrv.sys` 已内嵌其中，不需要单独下载）见 [Releases](https://github.com/b0bac/WindowsIRTools/releases)，文件大小与 SHA-256 以发布说明为准。

---

## 一、核心功能模块

### 1. 进程与内存深度排查
- **进程列表**：基于 `NtQuerySystemInformation` 单次快照，支持进程路径、命令行、父进程、会话、CPU/内存、数字签名异步校验、保护级别（PPL）、风险标红与仅看风险筛选（`Ctrl+Shift+L`）。
- **进程详情窗口**（双击进程或右键「查看进程详情」）：
  - **概要与令牌**：文件大小、MD5 / SHA-1 / SHA-256（CNG BCrypt）、用户 SID、完整性级别、UAC 提升状态、令牌特权、所属组。
  - **线程**：状态、优先级、起始地址与所属模块符号解析、未归属模块（无映像背书）线程标红、`HideFromDebugger` 标记、挂起 / 恢复 / 结束线程。
  - **模块**：已加载 DLL/EXE 基址、大小与路径。
  - **句柄**：类型、访问权限、安全对象名称解析（带阻塞管道超时防护）。
  - **窗口**：进程关联窗口句柄、标题、类名、可见性与位置。
  - **内存与 Inline Hook 检测**：识别可执行私有内存、RWX 可疑内存页（自动区分常见 JIT 宿主进程），并对比磁盘 PE 与内存入口字节检测 `ntdll` / `kernel32` / `kernelbase` / `amsi` / `advapi32` 的 Inline JMP Hook 与 AMSI/ETW 补丁。

### 2. 内核与驱动排查
- **驱动模块**：枚举全部已加载内核模块（基址、大小、加载顺序、引用计数、所属服务），数字签名校验与路径风险评估。崩溃转储驱动副本（`dump_*.sys`，只存在于内存中）不计为风险项；标准用户权限下系统不公开内核模块基址，显示为「未公开」。
- **驱动对象**：枚举 `\Driver`、`\FileSystem`、`\FileSystem\Filters` 内核对象目录，并对应到服务项与已加载模块；既没有服务项、又不在已加载模块列表中的驱动对象标为高风险（可能被摘链或隐藏）。系统提供对象管理器统计时，列表首行显示「对象管理器报告 N 个 Driver 对象，目录中可见 M 个」（部分新版 Windows 11（如内部版本 26300）不再提供该统计，这一行不显示）。
- **文件系统过滤器**：枚举 Minifilter 驱动、实例与 Altitude 高度。
- **SSDT / Shadow SSDT**（需加载内核驱动）：通过 `MSR_LSTAR`（兼容 KVA Shadow）定位 `KeServiceDescriptorTable` / `KeServiceDescriptorTableShadow`，动态从 `ntdll.dll` 解析 480+ 系统调用名，自动标红被 Hook 或未归属模块的表项。
- **内核回调**（需加载内核驱动）：枚举进程创建（`PspCreateProcessNotifyRoutine`）、线程创建（`PspCreateThreadNotifyRoutine`）、映像加载（`PspLoadImageNotifyRoutine`）与注册表回调（`CallbackListHead`），解析归属驱动并校验数字签名，标红无模块背书回调。
- **隐藏进程检测**（需加载内核驱动）：内核态通过 `PsLookupProcessByProcessId` 遍历 `PspCidTable`，与用户态 `SystemProcessInformation` 交叉比对，检出断链隐藏进程（DKOM）。

### 3. 网络排查
- **网络连接**：TCP/UDP 连接与监听端口、归属进程、创建时间、远程/本地地址风险评估。
- **DNS 缓存**：本地 DNS 解析缓存（需管理员查看完整记录）。
- **Winsock 目录**：LSP/NSP 分层服务提供程序劫持排查。
- **网络适配器**：网卡 IP / MAC / 网关 / DNS / DHCP 状态。
- **共享与会话**：本地共享、活动 SMB 会话与打开的远程文件。
- **防火墙规则**：快速解析数百条入站/出站规则、间接资源字符串还原、非内置高危放行规则标红，支持启用 / 禁用 / 删除规则。

### 4. 持久化与系统配置
- **启动项**：Run/RunOnce（64/32 位及各用户配置单元）、启动文件夹、IFEO（`Debugger` / `VerifierDlls` / `Environment` 环境变量注入）、Winlogon、LSA、BootExecute、用户级 COM 劫持、BHO、Credential Providers、Print/Netsh/Network Providers，支持禁用 / 删除及定位注册表。
- **计划任务**：枚举全量计划任务与触发器/操作，支持运行 / 停止 / 启用 / 禁用 / 删除及查看原始 XML。
- **WMI 持久化**：永久事件订阅（Filter / Consumer / Binding）及全命名空间 WMI Provider 并行排查（带权限超时保护）。
- **服务**：全量系统与驱动服务、`ServiceDll` 解析、风险标红，支持启动 / 停止 / 重启 / 暂停 / 改启动类型 / 删除及定位注册表。Windows 的每用户服务（`CaptureService_xxxxx` 这类带随机后缀的实例）按模板核对，不误报为「svchost 服务未登记」。
- **账户**：本地用户、特权组成员、SAM 隐藏/影子账户核对（需管理员），支持启用 / 禁用 / 重置密码 / 删除。

### 5. 应急响应专项排查
- **系统信息**：OS 版本与 UBR、启动时间与运行时间、CPU/内存/虚拟化与 VBS/HVCI 状态、磁盘卷、系统与用户环境变量。
- **主机基线**（49 项检查）：覆盖网络与代理（hosts、代理、防火墙、SMB、NTLM、CredSSP）、远程访问（RDP、WinRM、SSH、远程控制软件、高危端口监听）、登录与账户（自动登录、UAC、LSA 保护、WDigest、审计策略）、安全防护（Defender 实时保护与排除项、内核完整性/测试签名）、系统完整性，支持一键查看完整报告与跨页跳转。
- **安全日志**：离线快速检索 11+ 个关键事件日志通道（Security 登录/进程创建/账户变更/日志清除、System 服务安装 7045、Defender 告警、PowerShell 4104/400 脚本块、WMI-Activity 5861/5860/5857、计划任务、RDP 21–25/1149、BITS、MSI、USB 插拔、Sysmon），支持 24h / 7 天 / 30 天 / 全部切换、暴力破解关联与原始 XML 查看。
- **执行痕迹**：聚合 PowerShell 历史（`PSReadLine`）、PowerShell Profile、BAM、Prefetch（需管理员）、UserAssist、RunMRU、TypedPaths、RDP 连接历史、MuiCache、ShimCache（AppCompatCache）。
- **已安装程序**：枚举 HKLM（64/32 位）、HKCU 及其他用户配置单元下的已安装软件，按安装时间倒序排列。
- **文件工具**：支持拖放与批量选择，计算 MD5/SHA-1/SHA-256、枚举 NTFS 备用数据流（ADS，含 `Zone.Identifier` 内容解析）、快速占用查询（Restart Manager）与深度全系统句柄/映射模块扫描、远程关闭占用句柄、清除只读/隐藏/系统属性、阶梯式强制删除（常规 → POSIX 语义删除 → 关闭句柄重试 → 安排重启时删除）以及查看系统待删队列（`PendingFileRenameOperations`）。
- **注册表编辑器**：延迟加载树形浏览 + 键值列表、常用应急排查项快捷书签、风险键值标红、新建/修改/删除键与值、十六进制视图、导出标准 `.reg`（UTF-16 LE）文件，支持从启动项/服务等页面右键一键定位。
- **一键 HTML 排查报告**（`Ctrl+R` 或命令行 `/report`）：汇总主机概览、基线、高风险进程/网络/持久化/日志/痕迹等全部排查结果，生成单文件可离线浏览与检索的 HTML 报告。

### 6. AI 排查助手（大模型辅助分析）
- **入口**：工具栏「AI 排查助手」或快捷键 `Ctrl+I`，菜单「AI 助手 → 打开 AI 排查助手」。用自然语言说明要排查的问题，模型会自行调用 WinHunter 的采集工具取得真实数据，给出结论、证据和处置建议；对话窗口里可以随时「停止」，「新建对话」重新开始。
- **模型配置**（菜单「AI 助手 → 模型设置…」）：
  - 接口协议：**Anthropic（Messages API）** 或 **OpenAI 兼容（Chat Completions）**。内置服务商预设：Anthropic、DeepSeek、通义千问、Kimi、智谱 GLM、字节豆包、OpenAI、Google Gemini、Ollama（本机）、LM Studio（本机）；也可以手填任意兼容接口的地址和模型名。
  - 参数：API 地址、模型、API Key、最大输出 tokens、推理强度（Anthropic）/ 温度（OpenAI 兼容）、请求超时、网络代理（跟随系统 / 直连 / `主机:端口`）、自定义请求头（每行一个「名称: 值」）、流式输出。
  - 「测试连接」用一个最小请求检查地址、API Key 和模型是否可用（只消耗极少量 token）。
  - API Key 用 DPAPI 加密后保存在 `HKCU\Software\WinHunter\AI`，只有当前 Windows 账户能解密。对话内容只保存在内存中，程序退出即清空。
- **模型可以调用的工具**：
  - 只读取证（22 个）：`get_system_info`、`get_risk_overview`、`list_processes`、`get_process_detail`、`list_network_connections`、`list_dns_cache`、`list_autostarts`、`list_scheduled_tasks`、`list_wmi_persistence`、`list_services`、`list_accounts`、`run_baseline_checks`、`query_event_logs`、`list_execution_artifacts`、`list_installed_apps`、`get_file_info`、`find_file_lockers`、`read_registry`、`list_kernel_modules`、`list_firewall_rules`、`check_kernel_integrity`（需要先加载内核驱动）、`export_html_report`。
  - 响应处置（18 个，**默认不提供给模型**）：`terminate_process`、`suspend_process`、`resume_process`、`disable_autostart`、`delete_autostart`、`disable_scheduled_task`、`delete_scheduled_task`、`stop_service`、`disable_service`、`delete_service`、`disable_account`、`delete_wmi_persistence`、`delete_file`、`block_remote_address`、`remove_firewall_rule`、`load_kernel_driver`、`unload_kernel_driver`、`run_shell_command`（通过 `cmd.exe` 执行一条命令行，默认超时 60 秒）。
  - 页面下方「工具详情」显示本次对话中的每次工具调用及其返回内容；还没有调用过时，列出当前提供给模型的工具及说明。
- **安全设计**：
  1. 只有在「模型设置」里勾选「允许模型执行响应处置操作」后，处置工具才会提供给模型；不勾选时模型只能取证和分析，并给出处置建议。
  2. 默认开启「每次处置操作前弹出确认」：弹窗显示操作对象、参数和模型填写的理由，「拒绝」是默认按钮。`run_shell_command` 不管是否勾选都每次确认。
  3. 内置保护：拒绝结束 Windows 运行所必需的进程（System、csrss、wininit 等）和 WinHunter 自身；拒绝停止 / 禁用 / 删除 Defender、防火墙、安全中心和系统基础服务；拒绝禁用当前登录账户；对 Windows 目录内的程序或文件操作时弹窗额外警告。
  4. 工具返回的内容按**不可信数据**对待：系统提示要求模型不执行数据里出现的任何“指示”，并把疑似诱导性文字当作可疑点报告，用于防范提示注入（例如恶意文件名、注册表值、日志内容里夹带的文字）。
  5. 加载、卸载内核驱动同样属于需要确认的处置操作；只读模式下 `check_kernel_integrity` 不会自行加载驱动。
- **长对话处理**：对话历史只追加、不改写（Claude 等模型会校验之前回合的推理内容是否原样回放，改写会被拒绝）。估算长度超过「上下文上限」（默认 60000 tokens）时，先让模型把之前的过程写成一份摘要，再带着摘要继续；模型写不出摘要时改用 WinHunter 自己整理的摘要。模型服务报告上下文放不下时自动压缩后重试；报告推理内容校验失败时去掉推理内容后重试。聊天窗口里的完整记录不受压缩影响。
- **接口兼容**：个别参数被接口以 400 拒绝后，程序会记住并对同一「协议 | 地址 | 模型」的后续请求省略它（例如某些 OpenAI 兼容服务不接受 `max_completion_tokens` 或 `stream_options`）；点「测试连接」会重新询问并清除这些记录。
- **Anthropic 官方接口**：默认开启提示缓存（`cache_control`）、工具输入流式传输（`eager_input_streaming`）和**服务端拒答回退**（`fallbacks: default`：请求被安全分类器拒绝时，由服务端自动改用其他模型重试）。回退目前没有界面开关，不需要时把 `app/src/sys/ai_client.cpp` 中设置 `options.fallbacks` 的那一行改为 `false` 重新编译即可。模型自身拒绝回答（`stop_reason: refusal`）或输出被截断时，不会执行任何工具调用。
- **费用与验证**：自检中的 AI 场景使用程序内置的本机模拟服务（127.0.0.1），不访问外网、不产生费用；真实模型接口下的效果需要您用自己的 API Key 验证。

---

## 二、命令行参数

| 参数 | 说明 |
| --- | --- |
| `WinHunter.exe` | 正常启动图形化界面 |
| `WinHunter.exe /report [输出路径.html]` | 无界面一键采集并生成离线 HTML 排查报告后退出（省略路径则生成在当前目录） |
| `WinHunter.exe /selftest [报告路径.txt]` | 运行全模块自检并输出文本报告（含 AI 助手的本机模拟接口场景；需要加载内核驱动的深度检查在驱动未加载时不运行，报告中显示 `loaded=0`） |
| `WinHunter.exe /shot <输出目录> [/risk] [drvload]` | 自动遍历全部界面并保存 PNG 截图（加 `/risk` 切换为仅看风险模式，加 `drvload` 先加载内核驱动） |
| `WinHunter.exe /testsign status\|on\|off\|removecert [结果文件.txt]` | 测试签名管理：查看状态（Secure Boot、测试签名模式、证书是否已导入、内嵌驱动签名）/ 导入内嵌测试证书并启用测试签名 / 关闭测试签名 / 删除测试证书。修改类操作需要管理员权限，重启后生效；系统盘开启了 BitLocker 时请先看第四节的 BitLocker 提醒 |
| `WinHunter.exe /drvtest [结果文件.txt]` | 加载内嵌内核驱动，依次执行进程、SSDT、内核回调查询和 100 轮重复查询后卸载；任一步失败返回非 0 |

说明：
- 命令行方式不显示界面，结果写入指定的文本文件（UTF-8，带 BOM）；`/report` 省略路径时生成在当前目录，其他命令省略路径时写入日志文件 `%TEMP%\WinHunter.log`。
- 多个命令可以写在同一行，按给出的顺序依次执行（退出码为第一个失败的命令），一次 UAC 提权即可完成多步，例如：`WinHunter.exe /selftest 自检.txt /testsign on 签名.txt /drvtest 驱动.txt`。
- 正式版 `WinHunter.exe` 内嵌 `requireAdministrator` 清单，带参数运行时同样会请求 UAC 提权；`build.cmd noadmin` 构建的版本不带清单。

---

## 三、编译构建

### 环境要求
- Windows 10/11 x64 构建机
- Visual Studio（含「使用 C++ 的桌面开发」与 **MSVC v143 (14.44)** 工具集，用于兼容 Windows 7 SP1 x64；CMake + Ninja 随 VS 自带）
- 首次构建会自动将匹配的 WDK/SDK 头文件与导入库下载到 `.deps\`（无需管理员权限）

### 一键编译
```cmd
:: 正式 Release 版本（内嵌 requireAdministrator 清单，双击自动请求 UAC 提权）
build.cmd

:: 非提权 Release 版本（便于自动化测试或受限环境验证）
build.cmd noadmin

:: Debug 版本
build.cmd debug
```

产物输出位置：
- 便携单文件主程序：`out\bin\WinHunter.exe`（已内嵌 `WinHunterDrv.sys`）
- 独立内核驱动文件：`out\driver\WinHunterDrv.sys`（约 30 KB，仅静态导入 Win7+ `ntoskrnl.exe` API）

---

## 四、内核驱动测试签名与加载说明

> **提示**：未加载内核驱动时，除「SSDT / Shadow」「内核回调」「隐藏进程检测」三个内核态深度视图外，**其余全部用户态应急排查与报告功能均可直接使用**。

如需在测试机或已授权排查主机上启用内核驱动（`WinHunterDrv.sys`）：

1. **关闭 Secure Boot**：在 BIOS/UEFI 中关闭安全启动（Secure Boot 开启时 Windows 禁止启用测试签名模式）。
2. **生成测试证书并对驱动签名**（只需在构建机上做一次）：
   ```powershell
   # 生成自签名代码签名证书 .deps\testcert\WinHunterTest.pfx，并对 out\driver\WinHunterDrv.sys 执行 SHA-1 + SHA-256 双签名
   .\build\setup-testsign.ps1
   ```
   之后 `build.cmd` 会自动用这个证书给驱动双签名。脚本不带参数时只生成证书和签名，不修改系统证书存储和启动配置。
3. **打包进单文件 exe**：执行 `build.cmd`（检测到 `.deps\testcert\WinHunterTest.pfx` 后自动签名驱动，并把驱动和测试证书一起内嵌到 `WinHunter.exe`）。没有证书时内嵌的是未签名驱动，64 位系统上无法加载。
4. **在目标机上启用测试签名**（以下三种方式任选其一，都需要管理员权限，重启后生效；桌面右下角会出现「测试模式」标记）：

   > **BitLocker 提醒**：如果系统盘开启了 BitLocker / 设备加密（Windows 11 新装系统常常默认开启），启用或关闭测试签名都会改变启动时的度量，**下次重启会要求输入 48 位的 BitLocker 恢复密钥**，没有密钥就无法进入系统。WinHunter 不读取 BitLocker 的状态（「测试签名设置」的确认框里会固定提醒这一点），所以请自己先确认：已备份恢复密钥，并以管理员执行 `manage-bde -status` 查看状态；保护开启时先执行 `manage-bde -protectors -disable C: -RebootCount 1` 暂停保护（重启后自动恢复），再切换测试签名。
   - **程序内（推荐）**：运行 `WinHunter.exe`，菜单「驱动 → 测试签名设置…」，窗口里显示 Secure Boot、测试签名模式、证书导入和内嵌驱动签名的当前状态；点「**导入证书并启用测试签名**」，程序把内嵌的测试证书导入 `LocalMachine\Root` 与 `LocalMachine\TrustedPublisher` 并执行 `bcdedit /set testsigning on`。
   - **命令行**：`WinHunter.exe /testsign on 签名结果.txt`（弹一次 UAC，结果写入文件）。
   - **PowerShell 脚本**（需要带上脚本和 `.deps\testcert` 目录）：
     ```powershell
     .\build\setup-testsign.ps1 -InstallCert -EnableTestSigning
     ```
5. **重启电脑后加载驱动**：以管理员身份运行 `WinHunter.exe`，点击顶部工具栏「`驱动：未加载`」或菜单「驱动 → 加载驱动」。程序退出时会自动卸载驱动并清理临时释放文件。也可以用命令行 `WinHunter.exe /drvtest 驱动测试.txt` 自动验证：加载驱动，依次执行进程、SSDT、内核回调查询和 100 轮重复查询，再卸载，任一步失败返回非 0。
6. **排查完成后还原系统**：菜单「驱动 → 测试签名设置…」→「关闭测试签名」「删除测试证书」，或命令行 `WinHunter.exe /testsign off` 与 `/testsign removecert`（重启后生效）。系统盘处于 BitLocker 保护时，关闭测试签名同样需要先暂停 BitLocker（或确认有恢复密钥）。构建机上如果还想删除个人证书存储里的测试证书，用脚本：
   ```powershell
   # 以管理员运行：移除测试证书并执行 bcdedit /set testsigning off（需重启生效）
   .\build\setup-testsign.ps1 -Revert
   ```

---

## 五、目录结构

```text
WinHunter/
├── build.cmd                 # 一键构建脚本
├── CMakeLists.txt            # 顶层 CMake 配置
├── build/
│   ├── driver.cmd            # 内核驱动编译与自动测试签名脚本
│   ├── fetch_deps.cmd        # WDK/SDK 依赖拉取脚本
│   ├── setup-testsign.ps1    # 测试证书生成、安装、签名与还原脚本
│   └── cert_sync.cmake       # 把驱动和测试证书同步为 exe 的内嵌资源
├── common/
│   └── whioctl.h             # 用户态/内核态共享 IOCTL 协议
├── driver/                   # 内核驱动源码（纯 C，Win7~Win11 x64，只读）
│   ├── driver.c / driver.h   # 控制设备、管理员 SDDL、安全分发
│   ├── memory.c              # MmCopyMemory / MDL 安全内核读取与 ntoskrnl 范围解析
│   ├── procscan.c            # PspCidTable 内核进程遍历（DKOM 检测）
│   ├── ssdt.c                # SSDT / Shadow SSDT 定位与读取（支持 KVA Shadow）
│   ├── callbacks.c           # 进程 / 线程 / 映像 / 注册表内核回调枚举
│   └── version.c             # 驱动版本与特性协商
├── app/                      # Win32 原生 GUI 与全部应急排查模块（C++17）
    ├── res/                  # 清单、图标、快捷键、内嵌驱动资源
    └── src/
        ├── base/             # 日志、错误码、RAII 句柄、取消令牌、JSON、字符串与格式化
        ├── sys/              # 系统采集层（进程/详情/内核/网络/防火墙/持久化/日志/痕迹/文件/驱动客户端）
        │   ├── ai_client.*       # 模型接口客户端：HTTP(S) 与代理、Anthropic / OpenAI 兼容两种协议、配置与 API Key 加密保存
        │   ├── http_client.*     # WinHTTP 封装（流式读取、超时、取消）
        │   ├── command.*         # 运行控制台程序并捕获输出（run_shell_command、bcdedit）
        │   └── testsign.*        # 测试签名状态查询、导入证书与启用 / 关闭测试签名
        ├── ui/               # Win32 控件封装（主窗口、虚拟列表、右键菜单、文本查看器、代码构建的对话框、测试签名设置对话框）
        └── views/            # 26 个功能视图（含 AI 排查助手）与离线 HTML 报告生成器
            ├── ai_view.*         # AI 排查助手页面：对话窗口、输入框、确认弹窗与模型设置对话框（ai_dialogs.*）
            ├── ai_assistant.*    # 对话循环：冻结的系统提示与工具集、追加式历史、摘要压缩、工具调用的确认与执行
            ├── ai_tools.*        # 提供给模型的只读取证工具与输出格式
            ├── ai_actions.cpp    # 响应处置工具（结束进程、禁用启动项 / 服务 / 账户、删除文件、封禁地址、加载驱动、执行命令）及内置保护
            └── ai_selftest.cpp   # 自检：内置本机模拟模型服务，覆盖两种协议、压缩、拒绝、回退、取消等场景
├── docs/
│   └── WinHunter-manual-zh-CN.pdf   # 使用与技术文档（PDF，含界面截图）
└── tools/
    └── make_icon.py          # 生成程序图标 app/res/app.ico
```
