# Security Policy

## Security Model

ZeroPUP is designed as a pure user-mode Windows security utility with a minimal attack surface:

1. **Zero Kernel Drivers**: No `.sys` driver is installed or loaded, preventing kernel-mode privilege escalation bugs and BSODs.
2. **Offline Cryptographic Verification**: Code-signature checks (`WinVerifyTrust` + `CryptCATAdmin*`) run strictly offline (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`) and never transmit user files or telemetry over the network.
3. **Local-Only IPC (`\\.\pipe\ZeroPUPApi`)**:
   - Created with `PIPE_REJECT_REMOTE_CLIENTS` to block all SMB/network access.
   - Protected by a scoped DACL (`SY`, `BA`, `IU`) and a strict 8 MB frame size cap.
4. **Process Hardening & v1.1.0 Multi-Layer Self-Defense**:
   - Restricts DLL search paths (`SetDllDirectoryW(L"")`, `SetDefaultDllDirectories`) to mitigate CWD DLL hijacking.
   - Enables `HeapEnableTerminationOnCorruption`, `ProcessImageLoadPolicy` (`NoRemoteImages`, `NoLowMandatoryLabelImages`), `ProcessExtensionPointDisablePolicy`, `ProcessDynamicCodePolicy` (on headless `ZeroPUPGuard.exe`), and MSVC Release mitigations (`/GUARD:CF`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/CETCOMPAT`).
   - **Kernel-Enforced Process & Thread DACL**: Explicitly denies `PROCESS_TERMINATE`, `PROCESS_SUSPEND_RESUME`, `PROCESS_VM_WRITE`, `THREAD_SUSPEND_RESUME`, and `THREAD_TERMINATE` to non-SYSTEM callers without `SeDebugPrivilege`, blocking standard PUP killers/suspenders (`taskkill`, `NtSuspendProcess`, `SuspendThread`).
   - **Windows Service SCM Recovery, DACL Lock & Directory NTFS ACLs**: Runs strictly as a `LocalSystem` Windows Service (`ZeroPUPGuardSvc`) installed under `C:\Program Files\ZeroPUP\` with runtime data isolated in `C:\ProgramData\ZeroPUP\`. Configures automatic 1s/2s/5s SCM restart, locks service DACL against unauthorized `sc stop`/`sc config`/`sc delete`, and hardens both install and `ProgramData` folders via language-independent SID SDDL (`SYSTEM`-only write). Upgrades and uninstalls go through an admin-impersonated `security.prepareMaintenance` RPC unlock flow.
   - **Hostile Suspension Detector**: Monitors `QueryUnbiasedInterruptTime` drift to detect hostile process freezes while ignoring normal OS sleep/hibernate.
   - **Rule & Config Integrity Self-Healing**: Seals SHA-256 + clean in-memory baselines of `pup_rules.json`, `trusted_signers.json`, `guard_config.json`, and `allowlist.json` and automatically restores unauthorized external modifications or deletions.
   - *Honest Threat-Model Boundary*: Because ZeroPUP intentionally ships **zero kernel drivers** and is not Microsoft ELAM/PPL-signed, a hostile process already running as `SYSTEM` with `SeDebugPrivilege` can still override user-mode DACLs; in that scenario, SCM recovery, companion watchdog resurrection, and tamper audit alerts provide rapid recovery and visibility.
5. **Reversible Quarantine Vault (`.zpq`)**:
   - Quarantined files are header-wrapped (`ZPQVAULT`) and XOR-masked so they cannot be executed accidentally while stored in `Data/Quarantine/`.
   - Browser shortcut remediation only strips injected command-line arguments and records a reversible backup in `Data/Quarantine/index.json`.

## Reporting a Vulnerability

If you discover a security vulnerability (such as an IPC privilege escalation, quarantine path traversal, or rule-parser crash), please **do not open a public issue**.

Instead, report it privately via **GitHub Security Advisories** on this repository (or contact the maintainer directly) with:
- A concise description of the issue and affected component (`ZeroPUPGuard`, `ZeroPUPUI`, or `zeropup_core`)
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security impact

We aim to acknowledge reports within 72 hours and ship a fix promptly.
