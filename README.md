<p align="center">
  <img src="src/ui/assets/ZeroPUP.png" width="112" alt="ZeroPUP Logo" />
</p>

<h1 align="center">ZeroPUP</h1>

<p align="center">
  <strong>Lightweight, Open-Source, Pure User-Mode PUP Real-Time Guard &amp; Cleaner for Windows 10/11 (x64)</strong>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/heyang1743/ZeroPUP/releases/latest"><img src="https://img.shields.io/github/v/release/heyang1743/ZeroPUP?style=flat-square&label=Release" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/Stack-C%2B%2B20%20%2B%20Slint-10B981?style=flat-square" alt="Tech Stack" />
  <img src="https://img.shields.io/badge/Kernel%20Driver-None%20(User--Mode)-38BDF8?style=flat-square" alt="Pure User Mode" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

---

**ZeroPUP** is a lightweight, open-source (MIT), **pure user-mode, zero-kernel-driver** Potentially Unwanted Program (PUP) real-time guard and on-demand cleaner for **Windows 10 (1809+) and Windows 11 (x64)**.

Built entirely with **C++20, native Win32 security APIs, and a native Slint C++20 UI**—with **zero Qt, zero WebView2/Electron, and zero `.sys` kernel drivers**—ZeroPUP focuses on stopping adware, bundled silent installers, rogue kernel-driver droppers, persistence respawners, default-browser/`UserChoice` hijackers, and AMSI tampering with minimal resource usage and near-zero false positives.

---

## Key Features

- **Pure User-Mode & Lightweight Native UI**
  - Zero `.sys` kernel drivers—100% compatible with **HVCI (Memory Integrity)** and **UEFI Secure Boot**, with zero BSOD risk.
  - Native **Slint C++20** desktop frontend (`ZeroPUPUI.exe`, frameless modern Dark/Light themes, EN/ZH bilingual UI, DPI-aware native Win32 tray host) paired with a compact `LocalSystem` background service (`ZeroPUPGuard.exe`).
  - Compiled with full PE exploit mitigations: `CFG`, `CETCOMPAT`, `HIGHENTROPYVA`, `DYNAMICBASE`, and `NXCOMPAT`.

- **Installer-Only `LocalSystem` Service Architecture (`ZeroPUPGuardSvc` + `ZeroPUPUI`)**
  - Installs cleanly to `C:\Program Files\ZeroPUP\` via the official Inno Setup installer (`ZeroPUP-*-windows-x64-setup.exe`), keeping runtime logs, configuration, allowlist, and quarantined `.zpq` vault isolated in `C:\ProgramData\ZeroPUP\`.
  - Runs `ZeroPUPGuardSvc` in Session 0 with `WTSQueryUserToken` & `HKEY_USERS` multi-user enumeration so daily UI operations require zero UAC prompts.
  - Full-duplex asynchronous (`FILE_FLAG_OVERLAPPED`) local-only Named Pipe JSON-RPC 2.0 (`\\.\pipe\ZeroPUPApi`, `PIPE_REJECT_REMOTE_CLIENTS`).

- **Deep PUP Inspection & Multi-Layer Real-Time Guard**
  - **Multi-Layer PKCS#7 Nested Signature Inspection**: Extracts primary and nested `szOID_NESTED_SIGNATURE` signers, separating native Microsoft OS signers from third-party WHQL wrappers (`Microsoft Windows Hardware Compatibility Publisher`) to catch rogue WHQL-wrapped PUP drivers without false positives on legitimate hardware drivers.
  - **PE Section & Context Heuristics**: Lightweight read-only PE header inspection catches UPX-packed modules with blank-disguised `VersionInfo`, RWX driver sections, and white-signed silent installers bundled inside PUP ad directories.
  - **Driver, Persistence & Hijack Defense**:
    - Dedicated real-time `%SystemRoot%\System32\drivers\` `.sys` drop guard (catches rogue drivers before service load) plus customizable `Downloads` / `Desktop` / `%TEMP%` watcher and process launch suspend-and-ask guard.
    - Deep registry & persistence triage: `Run`/`RunOnce`, Task Scheduler 2.0, Windows Services, `Winlogon\Shell` & `Userinit`, `svchost` `ServiceDll`, per-user COM CLSID, IFEO debuggers, browser `.lnk` shortcut URL hijacks, and `UserChoice` default browser/file hijacks (UCPD-compliant).
    - **AMSI Anti-Tamper Guard**: Audits and monitors `AMSI\Providers` (including per-user COM overrides) and `AmsiEnable=0`, detecting high-frequency burst tampering with cooldown-protected safe rollback.
    - **Hardware Baseline Audit**: Read-only status dashboard for **HVCI**, **UEFI Secure Boot**, and **UCPD** with one-click shortcuts to Windows Security / Default Apps.
  - **Reversible Atomic Cleanup**: Terminates/freezes offending process trees → cleans persistence or strips hijacked `.lnk` arguments in place (preserving browser shortcuts) → encrypts/obfuscates removed files into the reversible `.zpq` Quarantine Vault with one-click restore.

- **Zero-Trust Open-Source Self-Defense & Anti-Tamper (v1.1.5)**
  - **Hardened Kernel & NTFS Boundaries**: Whitelist-only `D:P` Process/Thread/Service DACLs, `SYSTEM`-only NTFS ACLs on install and data directories, Windows SCM 1s/2s/5s auto-recovery, `QueryUnbiasedInterruptTime` hostile freeze detection, and SHA-256 `IntegrityGuard` auto-healing.
  - **Resistant to Source-Code Analysis**:
    - **Named-Pipe Caller Hard Identity Verification**: Verifies caller PID, full executable path, and sealed SHA-256 baseline on mutating RPCs—external scripts or elevated rogue processes are rejected (`-32003`) and logged.
    - **Server-Rendered 6-Digit Anti-OCR Visual Challenge**: Plaintext digits never leave `LocalSystem` service memory; required for disabling self-defense, stopping the service, weakening monitors/engines, adding allowlist entries, and upgrading/uninstalling.
    - **Optional PBKDF2-HMAC-SHA256 Tamper PIN** (120,000 iterations + random salt) + 5-strike brute-force lockout.
    - **Anti-`/VERYSILENT` Uninstall Protection**: Blocks silent uninstall/overwrite while Self-Defense is active; interactive upgrades/uninstalls prompt the standalone verification dialog.
    - **Zero-Lockout Escape Hatch**: If a user forgets their PIN, booting into **Windows Safe Mode** (`SM_CLEANBOOT != 0`) allows physical recovery via `ZeroPUPGuard.exe --safe-mode-reset` (hard-refused in normal mode).

- **External Hot-Reloadable JSON Rulebases (No Recompile Needed)**
  - [`rules/pup_rules.json`](rules/pup_rules.json): PUP signers, exact SHA-256 hashes, metadata patterns, context-override rules, persistence rules, and hijacked `ProgId` prefixes.
  - [`rules/trusted_signers.json`](rules/trusted_signers.json): Verified Microsoft & mainstream trusted publisher allowlist.
  - [`rules/driver_baseline.json`](rules/driver_baseline.json): Critical OS driver golden baseline & suspicious driver paths.
  - [`rules/vulnerable_drivers.json`](rules/vulnerable_drivers.json): Known rogue/vulnerable driver SHA-256 hashes, driver signers, and driver names.

---

## Architecture Overview

```text
ZeroPUPUI.exe (Slint C++20 + Native Win32 Tray + Maintenance Auth Dialog)
      │
      ▼  Full-Duplex Overlapped Named Pipe JSON-RPC 2.0 (\\.\pipe\ZeroPUPApi)
         + Caller PID / Path / Sealed SHA-256 Identity Verification
ZeroPUPGuard.exe (LocalSystem Windows Service: ZeroPUPGuardSvc)
      ├── Real-Time Monitors: FsMonitor (User Dirs + System32\drivers\), ProcMonitor, RegistryMonitor
      ├── ScanManager & SystemEnumerator (Quick PUP Triage / Custom Path Scan)
      ├── Detection Engines: PupSignature / PupMetadata / PersistenceHijack / DriverAndRegistry
      ├── Security Core: SelfDefense (DACL/ACL) + IntegrityGuard + TamperAuth (Visual Challenge / PBKDF2 PIN)
      └── Cleaner + Reversible QuarantineVault (.zpq) + Allowlist + External JSON RuleStore
```

---

## Installation

Download the latest signed-CI-provenance Windows x64 installer from [GitHub Releases](https://github.com/heyang1743/ZeroPUP/releases/latest):

- `ZeroPUP-<version>-windows-x64-setup.exe`
- `SHA256SUMS.txt` (verify integrity before installing)

> **Emergency Recovery (Forgotten Tamper PIN)**: Boot Windows into **Safe Mode**, open an elevated Command Prompt, and run:
> ```bat
> "C:\Program Files\ZeroPUP\ZeroPUPGuard.exe" --safe-mode-reset
> ```

---

## Building from Source

### Prerequisites
- Windows 10 (1809+) or Windows 11 (x64)
- Visual Studio 2022 (Desktop development with C++ / Build Tools)
- CMake 3.21+
- [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) (e.g., `v1.19.1`)

### Build & Test

Set `CMAKE_PREFIX_PATH` to your extracted Slint C++ SDK folder (the directory containing `lib\cmake\Slint\SlintConfig.cmake`), then run:

```powershell
cmake -S . -B build\v1.1.5 -A x64 -DCMAKE_PREFIX_PATH="C:\path\to\slint-sdk"
cmake --build build\v1.1.5 --config Release --parallel
ctest --test-dir build\v1.1.5 -C Release --output-on-failure
```

To build only the headless `ZeroPUPGuard.exe` daemon and unit tests without Slint SDK:

```powershell
cmake -S . -B build\headless -A x64 -DZEROPUP_BUILD_UI=OFF
cmake --build build\headless --config Release --parallel
ctest --test-dir build\headless -C Release --output-on-failure
```

All runtime binaries (`ZeroPUPUI.exe`, `ZeroPUPGuard.exe`, `slint_cpp.dll`, and `rules/`) are output together under `build\v1.1.5\bin\Release\`.

---

## Contributing PUP Rules

You don't need to write C++ to help improve ZeroPUP! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on submitting pull requests to [`rules/pup_rules.json`](rules/pup_rules.json), [`rules/trusted_signers.json`](rules/trusted_signers.json), [`rules/driver_baseline.json`](rules/driver_baseline.json), and [`rules/vulnerable_drivers.json`](rules/vulnerable_drivers.json).

---

## Security & Acknowledgments

- Security model and vulnerability disclosure: see [SECURITY.md](SECURITY.md).
- Licensed under the [MIT License](LICENSE).
- Built with the native Slint C++20 UI design system pioneered in [ZeroWall](https://github.com/heyang1743/ZeroWall).
