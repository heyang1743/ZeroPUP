<p align="center">
  <img src="src/ui/assets/ZeroPUP.png" width="112" alt="ZeroPUP Logo" />
</p>

<h1 align="center">ZeroPUP</h1>

<p align="center">
  <strong>开源免费、纯用户态、零内核驱动的 Windows 10/11 轻量流氓软件（PUP）实时防护与清理工具</strong>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://github.com/heyang1743/ZeroPUP/releases/latest"><img src="https://img.shields.io/github/v/release/heyang1743/ZeroPUP?style=flat-square&label=Release" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/Stack-C%2B%2B20%20%2B%20Slint-10B981?style=flat-square" alt="Tech Stack" />
  <img src="https://img.shields.io/badge/Kernel%20Driver-Zero%20(纯用户态)-38BDF8?style=flat-square" alt="Pure User Mode" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

---

**ZeroPUP** 是一款面向 **Windows 10 (1809+) 与 Windows 11 (x64)** 的开源免费（MIT）、**纯用户态、零内核驱动**的轻量级 **PUP（潜在不受欢迎程序 / 流氓软件 / 静默捆绑器 / 快捷方式与默认程序劫持）实时防护与按需清理工具**。

完全基于 **C++20 + Windows 原生安全接口 + 原生 Slint C++20 界面** 构建——**零 Qt、零 WebView2/Electron、零 `.sys` 内核驱动**，专注以极低内存占用、极低规则维护成本与近乎零误报，精准拦截国产/海外流氓全家桶、静默推装器、流氓驱动落盘、持久化复活、默认浏览器劫持与 AMSI 篡改。

---

## 核心特性

- **纯用户态零驱动 & 极简原生桌面界面**
  - 零 `.sys` 内核驱动，100% 兼容 **HVCI（内存完整性保护）** 与 **UEFI 安全启动**，彻底消除第三方驱动蓝屏风险。
  - 原生 **Slint C++20** 前端（`ZeroPUPUI.exe`，无边框深/浅双主题、中英双语、原生 Win32 高 DPI 托盘宿主），搭配极简轻量的 `LocalSystem` 后台服务（`ZeroPUPGuard.exe`）。
  - 全量 Release 二进制开启 `CFG`、`CETCOMPAT`、`HIGHENTROPYVA`、`DYNAMICBASE`、`NXCOMPAT` 安全缓解编译选项。

- **纯安装包 + `LocalSystem` 系统服务架构（`ZeroPUPGuardSvc` + `ZeroPUPUI`）**
  - 通过官方 Inno Setup 安装包（`ZeroPUP-*-windows-x64-setup.exe`）安装至 `C:\Program Files\ZeroPUP\`，运行日志、配置、白名单与 `.zpq` 隔离区严格分离存储于 `C:\ProgramData\ZeroPUP\`。
  - 后台 `ZeroPUPGuardSvc` 统一以 `LocalSystem` 权限在 Session 0 常驻运行，并通过 `WTSQueryUserToken` 与 `HKEY_USERS` 精确遍历所有真实用户目录与注册表项，日常操作界面无需反复弹 UAC。
  - 前后端采用全双工异步（`FILE_FLAG_OVERLAPPED`）本地安全命名管道 JSON-RPC 2.0（`\\.\pipe\ZeroPUPApi`，强制 `PIPE_REJECT_REMOTE_CLIENTS`）通信。

- **多维度深度检测与事前实时防线**
  - **多层 PKCS#7 嵌套签名穿透**：完整提取主签名与所有 `szOID_NESTED_SIGNATURE` 嵌套签发主体，精确区分微软 OS 原生签名与第三方 WHQL 硬件认证签名，打穿套壳 WHQL 的流氓驱动，同时保证正常硬件驱动零误报。
  - **轻量 PE 节区与白签夹带上下文检测**：纯文件头只读解析识别 UPX 加壳 + 空白 `VersionInfo` 伪装模块、老旧非 HVCI RWX 驱动节区，以及藏身流氓 `\Ad\` 目录的合法白签静默推装器。
  - **驱动、持久化与劫持全链路防护**：
    - 专用 `%SystemRoot%\System32\drivers\` 实时 `.sys` 落盘守卫（抢在流氓驱动加载进 Ring-0 前拦截），叠加用户 `Downloads` / `Desktop` / `%TEMP%` 实时文件守护与新进程启动挂起决策弹窗。
    - 深度注册表与持久化体检：覆盖 `Run`/`RunOnce`、Task Scheduler 2.0、Windows 服务、`Winlogon\Shell` 与 `Userinit`、`svchost` `ServiceDll`、每用户 COM CLSID 劫持、IFEO 映像劫持、浏览器 `.lnk` 推广参数劫持，以及全用户 `UserChoice` 默认浏览器/文件关联劫持（严格遵循 Windows 11 UCPD 合规恢复）。
    - **AMSI 防篡改与高频爆破检测**：静态审计并实时监控 `AMSI\Providers`（含每用户 COM 覆盖）与 WSH `AmsiEnable=0`，支持 10 秒高频写入爆破告警与防死循环冷却回滚。
    - **Windows 底层硬件防线基线**：只读审计 **HVCI 内存完整性**、**UEFI 安全启动** 与 **UCPD 默认程序保护** 状态，支持一键直达系统设置开启。
  - **原子化可逆清理**：挂起/终止关联进程树 → 清除持久化或无损剥离 `.lnk` 劫持参数（保留浏览器快捷方式本体）→ 混淆封装为 `.zpq` 移入可逆隔离区，支持一键还原。

- **面向开源场景的零信任防反操控自保护（v1.1.5）**
  - **内核级对象与目录加固**：纯白名单 `D:P` 进程/线程/服务 DACL、`SYSTEM`-only 目录 NTFS ACL、Windows SCM 1s/2s/5s 故障自动拉起、`QueryUnbiasedInterruptTime` 恶意挂起探测与 `IntegrityGuard` 配置/规则 SHA-256 自动自愈。
  - **看透源码也关不掉后端**：
    - **命名管道调用方硬验身**：对所有变更类 RPC 强制校验客户端进程 PID、完整镜像路径及启动封存的二进制 SHA-256 基线，外部脚本或提权流氓程序直接拒收（`-32003`）并记入防篡改日志。
    - **服务端渲染 6 位抗 OCR 动态图形挑战码**：明文数字永不离开 `LocalSystem` 服务内存；关闭自保护、停服、关闭/暂停实时防护、关闭引擎、**添加白名单**以及升级/卸载均强制验证。
    - **可选 PBKDF2-HMAC-SHA256 维护密码（Tamper PIN）**（120,000 次迭代 + 随机盐），叠加 5 次错误 30 秒防爆破锁定。
    - **抗 `/VERYSILENT` 静默卸载保护**：自保护开启时硬拦截静默卸载与静默覆盖安装；正常交互升级/卸载自动弹出独立安全验证窗口。
    - **零锁死物理退路**：若遗忘维护密码，仅需重启进入 **Windows 安全模式**（`SM_CLEANBOOT != 0`），管理员运行 `ZeroPUPGuard.exe --safe-mode-reset` 即可物理重置（正常模式下硬拒绝）。

- **4 份外置热重载 JSON 规则库（免重编译更新）**
  - [`rules/pup_rules.json`](rules/pup_rules.json)：PUP 数字签名、用户态精确 SHA-256、元数据特征、白签夹带上下文规则、持久化特征及劫持 `ProgId` 前缀。
  - [`rules/trusted_signers.json`](rules/trusted_signers.json)：微软及主流合法厂商签名白名单。
  - [`rules/driver_baseline.json`](rules/driver_baseline.json)：关键系统驱动黄金基线与可疑驱动路径特征。
  - [`rules/vulnerable_drivers.json`](rules/vulnerable_drivers.json)：高危流氓/已知漏洞驱动 SHA-256、驱动签名商与驱动名规则。

---

## 架构概览

```text
ZeroPUPUI.exe（Slint C++20 桌面界面 + 原生 Win32 托盘 + 维护验证弹窗）
      │
      ▼  全双工异步本地命名管道 JSON-RPC 2.0（\\.\pipe\ZeroPUPApi）
         + 调用方 PID / 镜像路径 / 封存 SHA-256 硬验身
ZeroPUPGuard.exe（LocalSystem 系统服务：ZeroPUPGuardSvc）
      ├── 实时监控：FsMonitor（用户目录 + System32\drivers\）、ProcMonitor、RegistryMonitor
      ├── 扫描调度：ScanManager + SystemEnumerator（快速 PUP 体检 / 自定义目录扫描）
      ├── 4 大检测引擎：PupSignature / PupMetadata / PersistenceHijack / DriverAndRegistry
      ├── 安全底座：SelfDefense（DACL/ACL）+ IntegrityGuard + TamperAuth（图形挑战码 / PBKDF2 PIN）
      └── 清理引擎：Cleaner + 可逆隔离区（.zpq）+ 白名单 + 外置 JSON 规则库
```

---

## 安装与应急重置

请前往 [GitHub Releases](https://github.com/heyang1743/ZeroPUP/releases/latest) 下载由 GitHub Actions 公开源码自动构建的官方安装包：

- `ZeroPUP-<version>-windows-x64-setup.exe`
- `SHA256SUMS.txt`（安装前建议核对哈希）

> **安全模式物理重置（忘记维护密码时）**：重启进入 Windows **安全模式**，以管理员身份运行命令提示符并执行：
> ```bat
> "C:\Program Files\ZeroPUP\ZeroPUPGuard.exe" --safe-mode-reset
> ```

---

## 从源码构建

### 构建环境
- Windows 10 (1809+) 或 Windows 11 (x64)
- Visual Studio 2022（C++ 桌面开发 / Build Tools）
- CMake 3.21+
- [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases)（如 `v1.19.1`）

### 编译与测试

将 `CMAKE_PREFIX_PATH` 指向解压后的 Slint C++ SDK 目录（包含 `lib\cmake\Slint\SlintConfig.cmake`），执行：

```powershell
cmake -S . -B build\v1.1.5 -A x64 -DCMAKE_PREFIX_PATH="C:\path\to\slint-sdk"
cmake --build build\v1.1.5 --config Release --parallel
ctest --test-dir build\v1.1.5 -C Release --output-on-failure
```

如果只需要编译无界面后台服务（`ZeroPUPGuard.exe`）与单元测试，无需 Slint SDK：

```powershell
cmake -S . -B build\headless -A x64 -DZEROPUP_BUILD_UI=OFF
cmake --build build\headless --config Release --parallel
ctest --test-dir build\headless -C Release --output-on-failure
```

构建产物统一输出至 `build\v1.1.5\bin\Release\`（包含 `ZeroPUPUI.exe`、`ZeroPUPGuard.exe`、`slint_cpp.dll` 及 `rules/`）。

---

## 参与贡献 PUP 规则

无需编写 C++ 代码也可以帮助完善 ZeroPUP！请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)，了解如何通过 PR 向 `rules/*.json` 贡献高质量、零误报的流氓软件与驱动规则。

---

## 安全与开源协议

- 安全模型与漏洞反馈请参阅 [SECURITY.md](SECURITY.md)。
- 本项目基于 [MIT License](LICENSE) 开源。
- 界面设计体系沿用原生 Slint C++20 轻量设计语言（源自 [ZeroWall](https://github.com/heyang1743/ZeroWall)）。
