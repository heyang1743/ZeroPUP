# Security Policy

## Security Model

ZeroPUP is designed as a pure user-mode Windows security utility with a minimal attack surface:

1. **Zero Kernel Drivers**: No `.sys` driver is installed or loaded, preventing kernel-mode privilege escalation bugs and BSODs.
2. **Offline Cryptographic Verification**: Code-signature checks (`WinVerifyTrust` + `CryptCATAdmin*`) run strictly offline (`WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE`) and never transmit user files or telemetry over the network.
3. **Local-Only IPC (`\\.\pipe\ZeroPUPApi`)**:
   - Created with `PIPE_REJECT_REMOTE_CLIENTS` to block all SMB/network access.
   - Protected by a scoped DACL (`SY`, `BA`, `IU`) and a strict 8 MB frame size cap.
4. **Process Hardening**:
   - Restricts DLL search paths (`SetDllDirectoryW(L"")`, `SetDefaultDllDirectories`) to mitigate CWD DLL hijacking.
   - Enables `HeapEnableTerminationOnCorruption`, `ProcessImageLoadPolicy` (`NoRemoteImages`, `NoLowMandatoryLabelImages`), and MSVC Release mitigations (`/GUARD:CF`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/CETCOMPAT`).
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
