# Contributing to ZeroPUP

Thank you for your interest in contributing to **ZeroPUP**! Contributions are welcome in two main areas: **PUP rulebase curation** and **C++20 / Slint engine & UI development**.

---

## 1. Contributing PUP Rules (No C++ Required)

The core strength of ZeroPUP is its clean, external, low-false-positive JSON rulebase under [`rules/`](rules/):

- [`rules/pup_rules.json`](rules/pup_rules.json): PUP signer matches, PE metadata/footprint patterns, persistence task/service patterns, and browser shortcut hijack patterns.
- [`rules/trusted_signers.json`](rules/trusted_signers.json): Verified legitimate publishers that should bypass heuristic metadata matching.

### Rule Quality Guidelines (Zero False Positives First)
1. **Prefer Authenticode signer rules (`pup_signers`) over broad filename substrings** whenever a PUP publisher signs its installers.
2. **Avoid overly generic tokens** (e.g., `"setup"`, `"update"`, `"helper"`, `"clean"`) that could collide with normal software.
3. **Provide verifiable evidence in your PR description**:
   - Sample publisher / signer Subject name (exact string from file properties or `Get-AuthenticodeSignature`)
   - Typical install path, scheduled task/service name, or browser hijack argument
   - Why it qualifies as a PUP (bundled install without clear consent, deceptive popups, persistent respawn, homepage hijacking)
4. **Validate JSON syntax** and run `zeropup_tests` locally (or let GitHub Actions verify your PR automatically).

---

## 2. Contributing C++20 / Slint Code

### Local Setup
1. Install **Visual Studio 2022** (C++ Desktop workload) and **CMake 3.21+**.
2. Download the [Slint C++ MSVC AMD64 SDK](https://github.com/slint-ui/slint/releases) (or use the `win64-headless` preset if only touching `src/common/`, `src/core/`, or `src/guard/`).
3. Configure, build, and run tests:
   ```bat
   set SLINT_SDK_DIR=C:\path\to\slint-sdk
   cmake --preset win64-msvc
   cmake --build --preset win64-release --parallel
   ctest --test-dir build\win64 -C Release --output-on-failure
   ```

### Coding Principles
- Keep ZeroPUP **100% pure user-mode C++20 + Win32 + Slint** (no kernel drivers, no Qt, no WebView2/Electron).
- Keep all external detectors implementing [`zeropup::IDetector`](src/core/engines/detector.h) and registered via [`EngineRegistry`](src/core/engines/engine_registry.h).
- Never make remediation destructive without a reversible path (use `QuarantineVault` or reversible argument backups).
- Add unit tests in [`tests/test_main.cpp`](tests/test_main.cpp) for new parsers, rule matchers, or remediation behaviors.
