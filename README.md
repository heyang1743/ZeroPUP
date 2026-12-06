# ZeroPUP

**English** | [简体中文](README.zh-CN.md)

**ZeroPUP** is a lightweight, open-source (MIT), **pure user-mode, zero-kernel-driver** Potentially Unwanted Program (PUP) real-time guard and on-demand cleaner for **Windows 10 (1809+) and Windows 11 (x64)**.

Built entirely with **C++20, native Win32 APIs, and a native Slint C++20 UI**—with **zero Qt, zero WebView2/Electron, and zero `.sys` kernel drivers**—ZeroPUP focuses on stopping adware, bundled downloaders, scheduled-task/service respawners, and browser shortcut hijackers with minimal maintenance overhead and near-zero false positives, while providing a clean plugin architecture for future general-purpose antivirus modules.

---

## Key Features

- **Zero Kernel Driver & Zero Browser Bloat**
  - Pure user-mode Win32 architecture—100% compatible with HVCI (Memory Integrity) and Secure Boot, with zero BSOD risk.
  - Native **Slint C++20** desktop frontend (`ZeroPUPUI.exe`, frameless modern Dark/Light UI + bilingual EN/ZH + DPI-aware Win32 tray host) paired with an ultra-lightweight ~390 KB background daemon (`ZeroPUPGuard.exe`).
- **Installer-Only `LocalSystem` Service Architecture (`ZeroPUPGuardSvc` + `ZeroPUPUI`)**
  - Installs cleanly to `C:\Program Files\ZeroPUP\` via the official Inno Setup installer (`ZeroPUP-*-windows-x64-setup.exe`), keeping runtime logs, allowlist, and quarantined `.zpq` vault isolated in `C:\ProgramData\ZeroPUP\`.
  - Runs `ZeroPUPGuardSvc` strictly as a hardened `LocalSystem` Windows Service (Session 0) with `WTSQueryUserToken` & `HKEY_USERS` multi-user profile scanning so daily `ZeroPUPUI.exe` usage requires zero UAC prompts.
  - Communicates over a local-only Named-Pipe JSON-RPC 2.0 channel (`\\.\pipe\ZeroPUPApi`, `PIPE_REJECT_REMOTE_CLIENTS` + scoped DACL + kernel client-impersonation admin checks for maintenance operations).
- **External Hot-Reloadable JSON Rulebase (No Recompile Needed)**
  - [`rules/trusted_signers.json`](rules/trusted_signers.json): Offline Authenticode verification (embedded PKCS#7 + Windows system `.cat` catalog fallback via `WinVerifyTrust` / `CryptCATAdmin*`) bypasses verified Microsoft & trusted publishers to eliminate false positives.
  - [`rules/pup_rules.json`](rules/pup_rules.json): Community-maintainable rules for PUP signer reputation, PE version metadata & downloader wrappers, persistence task/service patterns, and browser `.lnk` shortcut URL hijacking.
- **Fast On-Demand PUP Triage & Atomic Reversible Remediation**
  - **Quick PUP Scan** inspects Startup Registry (`HKCU/HKLM` `Run`/`RunOnce` + `WOW6432Node`), Task Scheduler 2.0 tasks, third-party Windows Services, IFEO Debuggers, Desktop/Taskbar/Start Menu `.lnk` shortcuts, and running processes in seconds.
  - **Atomic Cleanup Chain**: Terminates matching processes → removes respawn persistence or strips injected `.lnk` URL arguments in place (never deleting the browser itself) → moves binaries into an obfuscated reversible vault (`.zpq`) with one-click restore and SHA-256 / Path / Signer allowlisting.
- **Resident Real-Time Guard**
  - Overlapped `ReadDirectoryChangesW` monitor with per-path debouncing watching `Downloads`, `Desktop`, and `%TEMP%` (customizable).
  - Lightweight process launch guard that suspends matched PUP processes and pushes an interactive decision alert to `ZeroPUPUI` (*Quarantine & Clean* / *Trust & Allowlist* / *Allow Once*).
- **Multi-Layer User-Mode Self-Defense & Anti-Tamper (v1.1.x)**
  - Kernel-enforced Process/Thread & Service DACL hardening denies `PROCESS_TERMINATE` / `PROCESS_SUSPEND_RESUME` / `THREAD_SUSPEND_RESUME` / `sc stop` / `sc delete`, plus `ProcessExtensionPointDisablePolicy` & `ProcessDynamicCodePolicy`.
  - SID-based NTFS ACL locking (`SYSTEM`-only write) on `C:\Program Files\ZeroPUP\` and `C:\ProgramData\ZeroPUP\`, paired with Windows SCM 1s/2s/5s auto-recovery, `QueryUnbiasedInterruptTime` hostile suspension detection, SHA-256 rule/config integrity self-healing, and an admin-authenticated maintenance unlock channel for seamless Inno Setup upgrades/uninstalls.
- **Extensible Architecture for Future AV Strategies**
  - Every detector implements a clean [`IDetector`](src/core/engines/detector.h) interface managed by [`EngineRegistry`](src/core/engines/engine_registry.h), with built-in Phase 3 extension slots ready for **YARA Rules**, **Privacy-First Cloud Hash Lookup (SHA-256 only)**, and **Signature-Aware Behavioral Guard**.

---

## Architecture Overview

```text
ZeroPUPUI.exe (Slint C++20 + Native Win32 Tray)
      │
      ▼  Named Pipe JSON-RPC 2.0 (\\.\pipe\ZeroPUPApi, local-only)
ZeroPUPGuard.exe (Portable Daemon / Windows Service)
      ├── FsMonitor (Overlapped ReadDirectoryChangesW) & ProcMonitor
      ├── ScanManager + SystemEnumerator (Quick PUP Triage / Custom Folders)
      ├── EngineRegistry (PupSignature / PupMetadata / PersistenceHijack + Future AV Slots)
      └── Cleaner + QuarantineVault (.zpq) + Allowlist + External JSON RuleStore
```

---

## Building from Source

### Prerequisites
- Windows 10 (1809+) or Windows 11 (x64)
- Visual Studio 2022 (Desktop development with C++ / Build Tools)
- CMake 3.21+
- [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) (e.g., `v1.19.1`)

### Build & Test

Set `SLINT_SDK_DIR` to your extracted Slint C++ SDK folder (the directory containing `lib\cmake\Slint\SlintConfig.cmake`), then run:

```bat
set SLINT_SDK_DIR=C:\path\to\slint-sdk
cmake --preset win64-msvc
cmake --build --preset win64-release --parallel
ctest --test-dir build\win64 -C Release --output-on-failure
```

To build only the headless `ZeroPUPGuard.exe` daemon and unit tests without Slint SDK:

```bat
cmake --preset win64-headless
cmake --build --preset win64-headless-release --parallel
ctest --test-dir build\win64-headless -C Release --output-on-failure
```

All runtime binaries (`ZeroPUPUI.exe`, `ZeroPUPGuard.exe`, `slint_cpp.dll`, and `rules/`) are output together under `build\win64\bin\Release\`.

---

## Contributing PUP Rules

You don't need to write C++ to help improve ZeroPUP! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on submitting pull requests to [`rules/pup_rules.json`](rules/pup_rules.json) and [`rules/trusted_signers.json`](rules/trusted_signers.json).

---

## Security & Acknowledgments

- Security model and vulnerability disclosure: see [SECURITY.md](SECURITY.md).
- Licensed under the [MIT License](LICENSE).
- Inspired by the early open-source concept of CSafe and built with the native Slint C++20 UI design system pioneered in [ZeroWall](https://github.com/heyang1743/ZeroWall).
