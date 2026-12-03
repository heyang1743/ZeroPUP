# ZeroPUP

[English](README.md) | **简体中文**

**ZeroPUP** 是一款面向 **Windows 10 (1809+) 与 Windows 11 (x64)** 的开源免费（MIT）、**纯用户态、零内核驱动**的轻量级 **PUP（潜在不受欢迎程序 / 流氓软件 / 捆绑广告 / 快捷方式劫持）实时防护与按需清理工具**。

完全基于 **C++20 + Windows 原生安全接口 + 原生 Slint C++20 界面** 构建——**零 Qt、零 WebView2/Electron、零 `.sys` 内核驱动**。聚焦以极低规则维护成本和近乎零误报拦截流氓软件、高速下载器捆绑、计划任务/服务复活与浏览器快捷方式劫持，同时在引擎层采用插件化接口，方便后续平滑扩展通用杀毒策略。

---

## 核心特性

- **零内核驱动 & 极简低内存原生界面**
  - 纯用户态实现，100% 兼容 HVCI（内存完整性保护）与 Secure Boot，彻底消除驱动级蓝屏风险。
  - 原生 **Slint C++20** 桌面前端（`ZeroPUPUI.exe`，无边框深/浅双主题、中英双语、原生 Win32 高 DPI 托盘宿主），搭配仅 ~390 KB 的轻量后台守护进程（`ZeroPUPGuard.exe`）。
- **双进程分离架构（便携零残留 / 系统服务双模式）**
  - **绿色便携模式**：双击 `ZeroPUPUI.exe` 即可自动以便携模式拉起 `ZeroPUPGuard.exe --portable`，所有配置与隔离数据保存于 `.\Data\`。
  - **Windows 服务模式**：支持一键安装 `ZeroPUPGuardSvc`（`--install-service`），开机自启后台守护，日常打开界面无需反复弹 UAC。
  - 前后端通过本地安全命名管道 JSON-RPC 2.0（`\\.\pipe\ZeroPUPApi`，强制 `PIPE_REJECT_REMOTE_CLIENTS` + 严格本地 DACL）通信。
- **外置 JSON 规则库（免重编译热更新）**
  - [`rules/trusted_signers.json`](rules/trusted_signers.json)：离线 Authenticode 验证（内嵌签名 + Windows 系统目录 `.cat` 校验），自动放行微软及主流可信发行商签名，从根源压低误报。
  - [`rules/pup_rules.json`](rules/pup_rules.json)：支持界面一键热重载与社区 PR 维护，涵盖 PUP 数字签名黑名单、PE 版本元数据/下载器特征、计划任务/服务复活特征、浏览器 `.lnk` 推广参数劫持规则。
- **秒级按需 PUP 体检 & 原子化可逆清理**
  - **快速 PUP 体检**：覆盖 `HKCU/HKLM` 启动项（含 `WOW6432Node`）、Task Scheduler 计划任务、第三方 Windows 服务、IFEO 映像劫持、桌面/任务栏/开始菜单 `.lnk` 快捷方式及运行中进程。
  - **联动清理与可逆隔离**：结束关联进程 → 清除持久化或无损剥离 `.lnk` 劫持参数（绝不误删浏览器本体）→ 混淆封装为 `.zpq` 移入隔离区，支持一键完整还原及 SHA-256 / 路径 / 签名白名单。
- **常驻后台守护**
  - 基于 Overlapped `ReadDirectoryChangesW` + 去抖机制监控 `Downloads`、`Desktop`、`%TEMP%`（支持自定义目录）新落地安装包与快捷方式。
  - 轻量新进程启动守护：命中 PUP 规则时挂起目标进程并向界面推送实时决策卡片（**隔离并清理 / 信任并加白 / 仅本次放行**）。
- **面向未来杀毒策略的插件扩展槽（`IDetector`）**
  - 已在 [`EngineRegistry`](src/core/engines/engine_registry.h) 与设置页面预留 **YARA 规则引擎**、**隐私优先纯 Hash 云查验** 与 **签名白名单加持的行为防护** 扩展槽位。

---

## 从源码构建

### 构建环境
- Windows 10 (1809+) 或 Windows 11 (x64)
- Visual Studio 2022（C++ 桌面开发 / Build Tools）
- CMake 3.21+
- [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases)（如 `v1.19.1`）

### 编译与测试

将环境变量 `SLINT_SDK_DIR` 指向解压后的 Slint C++ SDK 目录（包含 `lib\cmake\Slint\SlintConfig.cmake`），执行：

```bat
set SLINT_SDK_DIR=C:\path\to\slint-sdk
cmake --preset win64-msvc
cmake --build --preset win64-release --parallel
ctest --test-dir build\win64 -C Release --output-on-failure
```

如果只需要编译无界面后台守护进程（`ZeroPUPGuard.exe`）与单元测试，无需 Slint SDK：

```bat
cmake --preset win64-headless
cmake --build --preset win64-headless-release --parallel
ctest --test-dir build\win64-headless -C Release --output-on-failure
```

构建产物统一输出至 `build\win64\bin\Release\`（包含 `ZeroPUPUI.exe`、`ZeroPUPGuard.exe`、`slint_cpp.dll` 及 `rules/`）。

---

## 参与贡献 PUP 规则

无需编写 C++ 代码也可以帮助完善 ZeroPUP！请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)，了解如何通过 PR 向 [`rules/pup_rules.json`](rules/pup_rules.json) 与 [`rules/trusted_signers.json`](rules/trusted_signers.json) 贡献高质量、低误报的规则。

---

## 安全与开源协议

- 安全模型与漏洞反馈请参阅 [SECURITY.md](SECURITY.md)。
- 本项目基于 [MIT License](LICENSE) 开源。
- 界面设计体系沿用原生 Slint C++20 轻量设计语言（源自 [ZeroWall](https://github.com/heyang1743/ZeroWall)），项目最初转型灵感来源于早期开源项目 CSafe。
