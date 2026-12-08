#include "core/engines/driver_registry_detector.h"
#include "common/paths.h"

#include <windows.h>

#include <algorithm>
#include <filesystem>
#include <sstream>

namespace zeropup {

namespace {

bool isInListLower(const std::vector<std::string> &list, const std::string &needleLower)
{
    for (const auto &item : list) {
        if (item == needleLower) return true;
    }
    return false;
}

bool containsAnyLower(const std::string &haystackLower, const std::vector<std::string> &needles)
{
    for (const auto &n : needles) {
        if (!n.empty() && haystackLower.find(n) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// Transient/temp drop directories for user-mode default-app / desktop shell unsigned-binary checks.
// Intentionally excludes normal per-user install roots like %LocalAppData%\Chromium or %LocalAppData%\Programs!
bool isTransientDropPathLower(const std::string &pathLower)
{
    static constexpr const char *kTransient[] = {
        "\\temp\\",
        "\\tmp\\",
        "\\$pluginsdir\\",
        "\\users\\public\\",
        "\\inetcache\\",
        "\\temporary internet files\\"
    };
    for (const char *frag : kTransient) {
        if (pathLower.find(frag) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string trimAscii(std::string s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '"')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '"')) s.pop_back();
    return s;
}

bool isWinlogonShellClean(const std::wstring &rawVal)
{
    std::string s = toLowerAscii(trimAscii(wideToUtf8(expandEnvVars(rawVal))));
    if (s.empty()) return false;
    if (s == "explorer.exe") return true;
    // Allow exact %SystemRoot%\explorer.exe
    std::wstring norm = toLowerWide(normalizePath(rawVal));
    wchar_t winBuf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(winBuf, MAX_PATH);
    std::wstring winDir = (len > 0) ? toLowerWide(std::wstring(winBuf, len)) : L"c:\\windows";
    while (!winDir.empty() && winDir.back() == L'\\') winDir.pop_back();
    return norm == (winDir + L"\\explorer.exe");
}

bool isWinlogonUserinitClean(const std::wstring &rawVal)
{
    std::string s = wideToUtf8(expandEnvVars(rawVal));
    if (trimAscii(s).empty()) return false;

    wchar_t winBuf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(winBuf, MAX_PATH);
    std::wstring winDir = (len > 0) ? toLowerWide(std::wstring(winBuf, len)) : L"c:\\windows";
    while (!winDir.empty() && winDir.back() == L'\\') winDir.pop_back();
    std::string expectedFull = wideToUtf8(winDir) + "\\system32\\userinit.exe";

    std::stringstream ss(s);
    std::string token;
    int validCount = 0;
    while (std::getline(ss, token, ',')) {
        std::string t = toLowerAscii(trimAscii(token));
        if (t.empty()) continue;
        std::replace(t.begin(), t.end(), '/', '\\');
        if (t == "userinit.exe" || t == expectedFull || t == "system32\\userinit.exe") {
            ++validCount;
        } else {
            return false;
        }
    }
    return validCount >= 1;
}

std::vector<std::string> candidateSigners(const SignatureInfo &sig)
{
    if (!sig.allSignerNames.empty()) {
        return sig.allSignerNames;
    }
    if (!sig.signerName.empty()) {
        return { sig.signerName };
    }
    return {};
}

DetectionHit makeHit(const InspectContext &ctx, const std::string &ruleId, const std::string &ruleName,
        const std::string &category, Severity sev, const std::string &evidence)
{
    DetectionHit hit;
    hit.targetKind = ctx.target.kind;
    hit.ruleId = ruleId;
    hit.ruleName = ruleName;
    hit.engineName = "DriverAndRegistryDetector";
    hit.category = category;
    hit.severity = sev;
    hit.displayName = ctx.target.displayName;
    hit.filePath = ctx.target.filePath;
    hit.location = ctx.target.extraLocation;
    hit.valueName = ctx.target.extraValueName;
    hit.baselineValue = ctx.target.baselineValue;
    hit.relatedService = ctx.target.extraMeta;
    hit.signerName = ctx.signature.signerName;
    hit.signatureValid = ctx.signature.isValid;
    hit.sha256 = ctx.sha256;
    hit.evidence = evidence;
    if ((ctx.target.kind == TargetKind::KernelDriver || ctx.target.kind == TargetKind::MinifilterDriver
                || ctx.target.kind == TargetKind::ClassFilterHijack)
            && ctx.metadata.hasRwxSection) {
        hit.evidence += " [Non-HVCI RWX PE section detected]";
    }
    hit.pid = ctx.target.pid;
    return hit;
}

} // namespace

std::optional<DetectionHit> DriverAndRegistryDetector::evaluate(const InspectContext &ctx) const
{
    const auto kind = ctx.target.kind;
    const bool isDriverLike = (kind == TargetKind::KernelDriver || kind == TargetKind::MinifilterDriver
            || kind == TargetKind::ClassFilterHijack);
    const bool isDeepReg = (kind == TargetKind::ServiceDllHijack || kind == TargetKind::RegistryHijack
            || kind == TargetKind::ComHijack || kind == TargetKind::UserChoiceHijack
            || kind == TargetKind::AmsiTamper || kind == TargetKind::DesktopShellHijack);
    if (!isDriverLike && !isDeepReg && kind != TargetKind::WindowsService) {
        return std::nullopt;
    }

    const std::string pathLower = toLowerAscii(wideToUtf8(ctx.target.filePath));
    const std::vector<std::string> allSigners = candidateSigners(ctx.signature);
    const std::string svcNameLower = toLowerAscii(wideToUtf8(
            kind == TargetKind::ClassFilterHijack ? ctx.target.extraMeta : ctx.target.extraLocation));
    const std::string dispLower = toLowerAscii(ctx.target.displayName);

    std::error_code ec;
    const bool fileExists = !ctx.target.filePath.empty()
            && std::filesystem::is_regular_file(ctx.target.filePath, ec);

    // -------------------------------------------------------------------------
    // 1. BYOVD SHA-256 exact match (HIGHEST priority — overrides trusted_signers!)
    // -------------------------------------------------------------------------
    if (isDriverLike && !ctx.sha256.empty()) {
        std::string hashLower = toLowerAscii(ctx.sha256);
        for (const auto &b : ctx.rules.byovdDrivers) {
            if (hashLower == b.sha256Lower) {
                std::string ev = "BYOVD vulnerable driver matched (" + b.id;
                if (!b.cve.empty()) ev += ", " + b.cve;
                ev += "): " + b.reason;
                return makeHit(ctx, b.id, b.name, "byovd", b.severity, ev);
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Golden Baseline Violation on Critical Windows OS Services & Drivers
    //    (Zero virus DB needed: built-in OS driver/ServiceDll must live in System32 + MS signed)
    // -------------------------------------------------------------------------
    if (kind == TargetKind::KernelDriver || kind == TargetKind::ServiceDllHijack
            || kind == TargetKind::WindowsService) {
        if (!svcNameLower.empty() && isInListLower(ctx.rules.criticalOsServicesLower, svcNameLower)) {
            if (!ctx.target.filePath.empty() && !isUnderWindowsSystemDir(ctx.target.filePath)) {
                return makeHit(ctx, "HIJACK.Baseline.OsDriverPath",
                        "Critical OS Driver/Service Path Hijacked", "hijack", Severity::High,
                        "Built-in Windows service/driver '" + svcNameLower
                                + "' points outside System32: " + wideToUtf8(ctx.target.filePath));
            }
            if (fileExists && !ctx.isMicrosoftSigned) {
                return makeHit(ctx, "HIJACK.Baseline.OsDriverSignature",
                        "Critical OS Driver/Service Replaced by Non-Microsoft Binary", "hijack", Severity::High,
                        "Built-in Windows service/driver '" + svcNameLower + "' binary is not validly signed by Microsoft (signer: "
                                + (ctx.signature.signerName.empty() ? "Unsigned" : ctx.signature.signerName) + ").");
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2.5. PPLhost / Service Downgrade Defense (WindowsService abnormal svchost.exe)
    // -------------------------------------------------------------------------
    if (kind == TargetKind::WindowsService) {
        const std::string metaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        const bool abnormalSvchost = (metaLow.find("abnormal_svchost_path") != std::string::npos)
                || ((pathLower == "svchost.exe" || pathLower.ends_with("\\svchost.exe"))
                        && !ctx.target.filePath.empty()
                        && !isUnderWindowsSystemDir(ctx.target.filePath));
        if (abnormalSvchost) {
            return makeHit(ctx, "HIJACK.Service.AbnormalSvchostPath",
                    "Service Runs svchost.exe Outside Windows System Directory", "hijack", Severity::High,
                    "Service '" + svcNameLower + "' executes svchost.exe outside System32/SysWOW64 ("
                            + wideToUtf8(ctx.target.filePath)
                            + ") — matches PPLhost downgraded svchost sideloading pattern.");
        }
    }

    // -------------------------------------------------------------------------
    // 3. Kernel Driver & Minifilter Driver specific heuristics
    // -------------------------------------------------------------------------
    if (kind == TargetKind::KernelDriver || kind == TargetKind::MinifilterDriver) {
        // 3.0. Disguised non-.sys extension on Kernel/FS Driver (Intel #6 zanbacng.jpg APC driver bypass)
        if (!ctx.isMicrosoftSigned && (ctx.target.serviceType == 1 || ctx.target.serviceType == 2)) {
            const std::string rawCmdLow = toLowerAscii(wideToUtf8(ctx.target.commandLine));
            const std::string drvCheck = !pathLower.empty() ? pathLower : rawCmdLow;
            static constexpr const char *kFakeDrvExts[] = {
                ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".dat", ".tmp", ".txt"
            };
            for (const char *ext : kFakeDrvExts) {
                if (drvCheck.ends_with(ext)) {
                    return makeHit(ctx, "DRIVER.FakeExtensionPath",
                            "Kernel Driver Disguised with Non-.sys Media/Data Extension", "driver", Severity::High,
                            "Kernel/FS driver service '" + svcNameLower + "' ImagePath ends with disguised extension '"
                                    + ext + "' (" + wideToUtf8(ctx.target.filePath.empty() ? ctx.target.commandLine : ctx.target.filePath)
                                    + ") — matches Backdoor/Kantu zanbacng.jpg kernel APC driver pattern (Intel #6).");
                }
            }
        }

        // 3a. Known PUP kernel driver signer (inspect primary AND nested signers to defeat WHQL wrapping)
        for (const auto &signer : allSigners) {
            const std::string sLow = toLowerAscii(signer);
            for (const auto &r : ctx.rules.pupDriverSigners) {
                if (sLow.find(r.matchContainsLower) != std::string::npos) {
                    const bool nested = (!ctx.signature.signerName.empty()
                            && toLowerAscii(ctx.signature.signerName) != sLow);
                    return makeHit(ctx, r.id, r.name, r.category, r.severity,
                            std::string(nested ? "Driver nested-signed by known PUP vendor (" : "Driver signed by known PUP vendor (")
                                    + signer + "): " + r.reason);
                }
            }
        }

        // 3b. Known PUP driver/service name (skip Microsoft signed)
        if (!ctx.isMicrosoftSigned) {
            for (const auto &pat : ctx.rules.suspiciousDriverNamesLower) {
                if (!pat.empty() && (svcNameLower.find(pat) != std::string::npos
                                         || dispLower.find(pat) != std::string::npos)) {
                    return makeHit(ctx, "PUP.Driver.KnownName", "Known PUP Kernel/Filter Driver",
                            "driver", Severity::High,
                            "Kernel/Minifilter driver matches known PUP driver pattern '" + pat + "' ("
                                    + wideToUtf8(ctx.target.filePath) + ").");
                }
            }
        }

        // 3c. Non-standard drop path (Temp / AppData / Downloads / ProgramData / Public)
        if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted
                && containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower)) {
            const bool validSig = ctx.signature.isValid;
            return makeHit(ctx, "DRIVER.SuspiciousPath",
                    kind == TargetKind::MinifilterDriver ? "Minifilter Loaded from Suspicious Path"
                                                         : "Kernel Driver Loaded from Suspicious Path",
                    "driver", validSig ? Severity::Medium : Severity::High,
                    "Non-Microsoft driver loaded from suspicious drop location: " + wideToUtf8(ctx.target.filePath)
                            + " (signature: " + ctx.signature.statusText + ").");
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 4. Device Class UpperFilters / LowerFilters Hijack
    // -------------------------------------------------------------------------
    if (kind == TargetKind::ClassFilterHijack) {
        std::string fltLower = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        // Never flag protected native OS class filters (partmgr, volsnap, kbdclass, mouclass...)
        if (isInListLower(ctx.rules.protectedClassFiltersLower, fltLower)) {
            return std::nullopt;
        }

        for (const auto &signer : allSigners) {
            const std::string sLow = toLowerAscii(signer);
            for (const auto &r : ctx.rules.pupDriverSigners) {
                if (sLow.find(r.matchContainsLower) != std::string::npos) {
                    return makeHit(ctx, "HIJACK.ClassFilter.PupSigner",
                            "PUP Driver Injected into Device Class Filter Stack", "hijack", Severity::High,
                            "Filter '" + fltLower + "' in " + wideToUtf8(ctx.target.extraValueName)
                                    + " is signed by PUP vendor: " + signer);
                }
            }
        }

        if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
            if (containsAnyLower(fltLower, ctx.rules.suspiciousDriverNamesLower)
                    || containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower)
                    || (fileExists && !ctx.signature.isValid)) {
                return makeHit(ctx, "HIJACK.ClassFilter.Untrusted",
                        "Untrusted / Rogue Device Class Filter Driver", "hijack", Severity::High,
                        "Suspicious filter '" + fltLower + "' injected into " + wideToUtf8(ctx.target.extraLocation)
                                + "\\" + wideToUtf8(ctx.target.extraValueName) + " -> " + wideToUtf8(ctx.target.filePath)
                                + " (" + ctx.signature.statusText + ").");
            }
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 5. svchost Parameters\ServiceDll & PPLhost ServiceMain / LaunchProtected Hijack
    // -------------------------------------------------------------------------
    if (kind == TargetKind::ServiceDllHijack) {
        const std::string metaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        const bool isPplLaunched = (metaLow.find("ppl=1") != std::string::npos
                || metaLow.find("ppl=2") != std::string::npos
                || metaLow.find("ppl=3") != std::string::npos);
        const bool isLocalSystemObj = (metaLow.find("obj=localsystem") != std::string::npos
                || metaLow.find("obj=nt authority\\system") != std::string::npos);
        const bool hasDebugPriv = (metaLow.find("debug=1") != std::string::npos);

        // 5a. Known abused custom ServiceMain export (PPLhost Path 2: werui.dll!WerUIReportSilentProcessExit)
        if (metaLow.find("main=weruireportsilentprocessexit") != std::string::npos) {
            return makeHit(ctx, "HIJACK.Service.AbusedServiceMain",
                    "Abused Custom ServiceMain Export (PPLhost Pattern)", "hijack", Severity::High,
                    "Service '" + svcNameLower
                            + "' configures custom ServiceMain=WerUIReportSilentProcessExit (memory dump / PPL abuse vector).");
        }

        // 5b. PPLhost Path 1: Legacy non-PPL NetworkService (TapiSrv) escalated to LaunchProtected + SYSTEM/SeDebugPrivilege
        if (svcNameLower == "tapisrv" && isPplLaunched && (isLocalSystemObj || hasDebugPriv)) {
            return makeHit(ctx, "HIJACK.Service.PplDowngradeTamper",
                    "Windows Service Escalated to PPL + SYSTEM/SeDebug (PPLhost Pattern)", "hijack", Severity::High,
                    "Service 'TapiSrv' has anomalous LaunchProtected!=0 combined with "
                            + std::string(isLocalSystemObj ? "LocalSystem " : "")
                            + std::string(hasDebugPriv ? "SeDebugPrivilege " : "")
                            + "(matches PPLhost CVE-2024-26230 service tampering).");
        }

        // 5c. LaunchProtected service loading ServiceDll from outside System32/SysWOW64 (defeats downgraded Microsoft .cat DLLs)
        if (isPplLaunched && !ctx.target.filePath.empty() && !isUnderWindowsSystemDir(ctx.target.filePath)) {
            return makeHit(ctx, "HIJACK.Service.PplExternalServiceDll",
                    "PPL Service Loads ServiceDll Outside System32", "hijack", Severity::High,
                    "LaunchProtected service '" + svcNameLower + "' loads ServiceDll outside System32: "
                            + wideToUtf8(ctx.target.filePath) + ".");
        }

        for (const auto &signer : allSigners) {
            const std::string sLow = toLowerAscii(signer);
            for (const auto &r : ctx.rules.pupSigners) {
                if (sLow.find(r.matchContainsLower) != std::string::npos) {
                    return makeHit(ctx, "HIJACK.ServiceDll.PupSigner",
                            "PUP DLL Mounted Under svchost ServiceDll", "hijack", Severity::High,
                            "svchost service '" + svcNameLower + "' loads PUP-signed ServiceDll: "
                                    + wideToUtf8(ctx.target.filePath) + " (" + signer + ").");
                }
            }
        }
        if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
            const bool suspPath = containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower);
            const bool unsignedNonSys = fileExists && !ctx.signature.isValid && !isUnderWindowsSystemDir(ctx.target.filePath);
            if (suspPath || unsignedNonSys) {
                return makeHit(ctx, "HIJACK.ServiceDll.Suspicious",
                        "Suspicious Non-Microsoft svchost ServiceDll", "hijack", Severity::High,
                        "svchost service '" + svcNameLower + "' loads suspicious/unsigned DLL: "
                                + wideToUtf8(ctx.target.filePath) + " (" + ctx.signature.statusText + ").");
            }
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 6. Deep Registry Hijacks: Winlogon, AppInit_DLLs, AppCertDlls, Print\Monitors
    // -------------------------------------------------------------------------
    if (kind == TargetKind::RegistryHijack) {
        std::string valNameLow = toLowerAscii(wideToUtf8(ctx.target.extraValueName));
        std::string locLow = toLowerAscii(wideToUtf8(ctx.target.extraLocation));

        if (locLow.find("\\winlogon") != std::string::npos) {
            if (valNameLow == "shell" && !isWinlogonShellClean(ctx.target.commandLine)) {
                return makeHit(ctx, "HIJACK.Winlogon.Shell",
                        "Winlogon Shell Hijacked", "hijack", Severity::High,
                        "Winlogon\\Shell modified from explorer.exe to: " + wideToUtf8(ctx.target.commandLine));
            }
            if (valNameLow == "userinit" && !isWinlogonUserinitClean(ctx.target.commandLine)) {
                return makeHit(ctx, "HIJACK.Winlogon.Userinit",
                        "Winlogon Userinit Hijacked", "hijack", Severity::High,
                        "Winlogon\\Userinit modified from default userinit.exe to: " + wideToUtf8(ctx.target.commandLine));
            }
            return std::nullopt;
        }

        if (valNameLow == "appinit_dlls") {
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted && !ctx.target.commandLine.empty()) {
                return makeHit(ctx, "HIJACK.AppInitDlls",
                        "Global DLL Injection via AppInit_DLLs", "hijack", Severity::High,
                        "AppInit_DLLs loads non-trusted DLL into every GUI process: "
                                + wideToUtf8(ctx.target.commandLine));
            }
            return std::nullopt;
        }

        if (locLow.find("\\appcertdlls") != std::string::npos) {
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted && !ctx.target.filePath.empty()) {
                return makeHit(ctx, "HIJACK.AppCertDlls",
                        "Global Process Creation Hook via AppCertDlls", "hijack", Severity::High,
                        "AppCertDlls loads non-trusted DLL: " + wideToUtf8(ctx.target.filePath));
            }
            return std::nullopt;
        }

        if (locLow.find("\\print\\monitors\\") != std::string::npos) {
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted
                    && (containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower)
                            || (fileExists && !ctx.signature.isValid && !isUnderWindowsSystemDir(ctx.target.filePath)))) {
                return makeHit(ctx, "HIJACK.PrintMonitor",
                        "Suspicious Print Monitor Persistence DLL", "hijack", Severity::High,
                        "Spooler Print Monitor loads untrusted DLL into spoolsv.exe (SYSTEM): "
                                + wideToUtf8(ctx.target.filePath));
            }
            return std::nullopt;
        }

        const std::string regMetaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        if (regMetaLow == "kantu_registry_anchor") {
            return makeHit(ctx, "HIJACK.Reg.KantuAnchor",
                    "Backdoor/Kantu Machine Fingerprint Registry Anchor", "persistence", Severity::High,
                    "Detected Backdoor/Kantu registry anchor key at " + wideToUtf8(ctx.target.extraLocation)
                            + " (Intel #6).");
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 7. Per-User HKU COM CLSID Hijack (overriding HKLM system COM class)
    // -------------------------------------------------------------------------
    if (kind == TargetKind::ComHijack) {
        for (const auto &signer : allSigners) {
            const std::string sLow = toLowerAscii(signer);
            for (const auto &r : ctx.rules.pupSigners) {
                if (sLow.find(r.matchContainsLower) != std::string::npos) {
                    return makeHit(ctx, "HIJACK.Com.PupSigner",
                            "COM CLSID Hijacked by PUP Publisher", "hijack", Severity::High,
                            "Per-user COM override " + wideToUtf8(ctx.target.extraMeta) + " points to PUP-signed binary: "
                                    + wideToUtf8(ctx.target.filePath));
                }
            }
        }
        if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
            const bool suspPath = containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower);
            const bool unsignedFile = fileExists && !ctx.signature.isValid;
            // Require either unsigned binary or drop inside Temp/AppData/Downloads/Public overriding HKLM COM
            if (unsignedFile || suspPath) {
                return makeHit(ctx, "HIJACK.Com.ClsidOverride",
                        "Per-User COM CLSID Hijack Overriding System HKLM Class", "hijack", Severity::High,
                        "User hive COM class " + wideToUtf8(ctx.target.extraMeta)
                                + " overrides system HKLM COM with untrusted binary: "
                                + wideToUtf8(ctx.target.filePath) + " (" + ctx.signature.statusText + ").");
            }
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 8. Default-App UserChoice Hijack (27 assocs across 5 categories + ProgId->EXE verification)
    // -------------------------------------------------------------------------
    if (kind == TargetKind::UserChoiceHijack) {
        const std::string progLower = toLowerAscii(wideToUtf8(ctx.target.commandLine));
        const std::string metaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        const bool isUwp = (metaLow.find("uwp=1") != std::string::npos) || progLower.starts_with("appx");
        const bool isRealtime = (metaLow.find("realtime=1") != std::string::npos);

        // 8a. Tier A: Exact / prefix known PUP ProgId match
        if (!progLower.empty()) {
            for (const auto &pat : ctx.rules.hijackProgIdsLower) {
                if (pat.empty()) continue;
                const bool matched = (pat.back() == '.')
                        ? progLower.starts_with(pat)
                        : (progLower == pat);
                if (matched) {
                    return makeHit(ctx, "HIJACK.UserChoice.ProgId",
                            "Default App UserChoice Hijacked", "hijack", Severity::High,
                            "UserChoice (" + ctx.target.displayName + ") points to known PUP ProgId '"
                                    + wideToUtf8(ctx.target.commandLine)
                                    + "' (restore via Windows Settings -> Default Apps).");
                }
            }
        }

        // 8b. Tier B: ProgId -> real EXE reverse attribution (defeats brand-new rebranded ProgIds!)
        if (!isUwp && !ctx.target.filePath.empty()) {
            for (const auto &signer : allSigners) {
                const std::string sLow = toLowerAscii(signer);
                for (const auto &r : ctx.rules.pupSigners) {
                    if (!r.matchContainsLower.empty() && sLow.find(r.matchContainsLower) != std::string::npos) {
                        return makeHit(ctx, "HIJACK.UserChoice.PupHandler",
                                "Default App Redirected to PUP-Signed Application", "hijack", Severity::High,
                                "Default handler for " + ctx.target.displayName + " (ProgId '"
                                        + wideToUtf8(ctx.target.commandLine) + "') resolves to PUP-signed binary: "
                                        + wideToUtf8(ctx.target.filePath) + " [" + signer
                                        + "] (restore via Windows Settings -> Default Apps).");
                    }
                }
            }

            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
                const std::string fileNameLow = toLowerAscii(
                        wideToUtf8(std::filesystem::path(ctx.target.filePath).filename().wstring()));
                const std::string compLow = toLowerAscii(ctx.metadata.companyName);
                const std::string prodLow = toLowerAscii(ctx.metadata.productName);
                for (const auto &rule : ctx.rules.pupMetadata) {
                    const bool mHit = containsAnyLower(fileNameLow, rule.filenameContainsLower)
                            || containsAnyLower(compLow, rule.companyContainsLower)
                            || containsAnyLower(prodLow, rule.productContainsLower)
                            || containsAnyLower(pathLower, rule.pathContainsLower);
                    if (mHit) {
                        return makeHit(ctx, "HIJACK.UserChoice.PupHandler",
                                "Default App Redirected to Known PUP Application", "hijack", Severity::High,
                                "Default handler for " + ctx.target.displayName + " (ProgId '"
                                        + wideToUtf8(ctx.target.commandLine) + "') resolves to PUP binary ("
                                        + rule.id + "): " + wideToUtf8(ctx.target.filePath)
                                        + " (restore via Windows Settings -> Default Apps).");
                    }
                }

                // Unsigned handler residing in transient Temp / $PLUGINSDIR / Public drop folder
                // (never flag legitimate per-user open-source installs like %LocalAppData%\Chromium or %LocalAppData%\Programs)
                if (isTransientDropPathLower(pathLower) && fileExists && !ctx.signature.isValid) {
                    return makeHit(ctx, "HIJACK.UserChoice.PupHandler",
                            "Default App Redirected to Unsigned Temp/Drop Binary", "hijack", Severity::High,
                            "Default handler for " + ctx.target.displayName + " resolves to unsigned binary in temporary drop directory: "
                                    + wideToUtf8(ctx.target.filePath)
                                    + " (restore via Windows Settings -> Default Apps).");
                }
            }
        }

        // 8c. Tier C: Real-time unexpected default-app takeover (NEVER fires during static scans!)
        if (isRealtime && !isUwp && !ctx.target.baselineValue.empty()
                && !ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
            return makeHit(ctx, "HIJACK.UserChoice.UnexpectedChange",
                    "Real-Time Default App Association Changed", "hijack", Severity::Medium,
                    "Default app for " + ctx.target.displayName + " changed from '"
                            + wideToUtf8(ctx.target.baselineValue) + "' to '"
                            + wideToUtf8(ctx.target.commandLine) + "'"
                            + (ctx.target.filePath.empty() ? "" : (" -> " + wideToUtf8(ctx.target.filePath)))
                            + " (signer: " + (ctx.signature.signerName.empty() ? "Unsigned" : ctx.signature.signerName)
                            + "). Open Windows Default Apps if unintended.");
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 10. Desktop Wallpaper & Desktop Shell 5-Vector Hijack Defense (v1.1.7)
    // -------------------------------------------------------------------------
    if (kind == TargetKind::DesktopShellHijack) {
        const std::string metaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        const std::string cmdLow = toLowerAscii(wideToUtf8(ctx.target.commandLine));
        const std::string valLow = toLowerAscii(wideToUtf8(ctx.target.extraValueName));

        // 10a. Wallpaper Group Policy Lock (Policies\System\Wallpaper, NoDispBackgroundPage, NoChangingWallPaper)
        if (metaLow.find("wallpaper_policy_lock") != std::string::npos) {
            const bool isDomain = (metaLow.find("domain=1") != std::string::npos);
            const bool suspWp = containsAnyLower(cmdLow, ctx.rules.suspiciousWallpaperPathFragmentsLower)
                    || containsAnyLower(cmdLow, ctx.rules.suspiciousDriverPathFragmentsLower);
            if (!isDomain || suspWp) {
                return makeHit(ctx, "HIJACK.Desktop.WallpaperPolicyLock",
                        "Desktop Wallpaper Locked by Policy Registry Key", "hijack", Severity::High,
                        "Wallpaper change is locked via " + wideToUtf8(ctx.target.extraLocation)
                                + "\\" + wideToUtf8(ctx.target.extraValueName)
                                + " = '" + wideToUtf8(ctx.target.commandLine) + "'.");
            }
            return std::nullopt;
        }

        // 10b. Malicious Desktop .url Shortcut (e.g. fake Taobao / affiliate homepage .url)
        if (metaLow.find("desktop_url_shortcut") != std::string::npos) {
            // Never flag legitimate game launchers (Steam / Epic / Ubisoft / GOG)
            if (cmdLow.starts_with("steam://") || cmdLow.starts_with("com.epicgames.launcher://")
                    || cmdLow.starts_with("uplay://") || cmdLow.starts_with("battlenet://")) {
                return std::nullopt;
            }
            const std::string iconLow = toLowerAscii(wideToUtf8(ctx.target.extraValueName));
            for (const auto &pat : ctx.rules.maliciousUrlShortcutPatternsLower) {
                if (!pat.empty() && (cmdLow.find(pat) != std::string::npos
                                         || iconLow.find(pat) != std::string::npos)) {
                    return makeHit(ctx, "HIJACK.Desktop.MaliciousUrlShortcut",
                            "Malicious Promotional Desktop .url Shortcut", "hijack", Severity::High,
                            "Desktop shortcut '" + ctx.target.displayName + "' points to promotional/hijack URL matching '"
                                    + pat + "': " + wideToUtf8(ctx.target.commandLine));
                }
            }
            return std::nullopt;
        }

        // 10c. Screensaver Ad Hijack (Control Panel\Desktop\SCRNSAVE.EXE)
        if (metaLow.find("screensaver_ad") != std::string::npos) {
            if (!ctx.target.filePath.empty() && isUnderWindowsSystemDir(ctx.target.filePath)
                    && ctx.isMicrosoftSigned) {
                return std::nullopt;
            }
            for (const auto &signer : allSigners) {
                const std::string sLow = toLowerAscii(signer);
                for (const auto &r : ctx.rules.pupSigners) {
                    if (!r.matchContainsLower.empty() && sLow.find(r.matchContainsLower) != std::string::npos) {
                        return makeHit(ctx, "HIJACK.Desktop.ScreensaverAd",
                                "PUP Lockscreen / Screensaver Ad Hijack", "hijack", Severity::High,
                                "SCRNSAVE.EXE points to PUP-signed screensaver: "
                                        + wideToUtf8(ctx.target.filePath) + " (" + signer + ").");
                    }
                }
            }
            if (containsAnyLower(cmdLow, ctx.rules.suspiciousWallpaperPathFragmentsLower)
                    || containsAnyLower(pathLower, ctx.rules.suspiciousWallpaperPathFragmentsLower)) {
                return makeHit(ctx, "HIJACK.Desktop.ScreensaverAd",
                        "Known Adware Lockscreen / Screensaver Detected", "hijack", Severity::High,
                        "SCRNSAVE.EXE matches known lockscreen adware path: " + wideToUtf8(ctx.target.commandLine));
            }
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted
                    && isTransientDropPathLower(pathLower)) {
                return makeHit(ctx, "HIJACK.Desktop.ScreensaverAd",
                        "Untrusted Screensaver Loaded from Temporary Drop Directory", "hijack", Severity::High,
                        "SCRNSAVE.EXE points to non-trusted binary in temporary drop path: "
                                + wideToUtf8(ctx.target.filePath) + " (" + ctx.signature.statusText + ").");
            }
            return std::nullopt;
        }

        // 10d. Wallpaper Image Path pointing inside known PUP wallpaper ad folder
        if (metaLow.find("wallpaper_path") != std::string::npos) {
            if (containsAnyLower(cmdLow, ctx.rules.suspiciousWallpaperPathFragmentsLower)) {
                return makeHit(ctx, "HIJACK.Desktop.WallpaperPupPath",
                        "Desktop Wallpaper Set by Known PUP Wallpaper Suite", "hijack", Severity::Medium,
                        "Control Panel\\Desktop\\Wallpaper points inside known PUP wallpaper directory: "
                                + wideToUtf8(ctx.target.commandLine));
            }
            return std::nullopt;
        }

        // 10e. Desktop Background Context Menu Ad (Directory\Background\shell & shellex)
        if (metaLow.find("desktop_context_menu") != std::string::npos) {
            for (const auto &signer : allSigners) {
                const std::string sLow = toLowerAscii(signer);
                for (const auto &r : ctx.rules.pupSigners) {
                    if (!r.matchContainsLower.empty() && sLow.find(r.matchContainsLower) != std::string::npos) {
                        return makeHit(ctx, "HIJACK.Desktop.ContextMenuAd",
                                "PUP Desktop Right-Click Context Menu Injection", "hijack", Severity::High,
                                "Desktop context menu '" + ctx.target.displayName + "' invokes PUP-signed binary: "
                                        + wideToUtf8(ctx.target.filePath) + " (" + signer + ").");
                    }
                }
            }
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
                const std::string fileNameLow = ctx.target.filePath.empty() ? std::string()
                        : toLowerAscii(wideToUtf8(std::filesystem::path(ctx.target.filePath).filename().wstring()));
                for (const auto &rule : ctx.rules.pupMetadata) {
                    if (containsAnyLower(fileNameLow, rule.filenameContainsLower)
                            || containsAnyLower(pathLower, rule.pathContainsLower)) {
                        return makeHit(ctx, "HIJACK.Desktop.ContextMenuAd",
                                "PUP Desktop Right-Click Context Menu Injection", "hijack", Severity::High,
                                "Desktop context menu '" + ctx.target.displayName + "' matches PUP rule "
                                        + rule.id + ": " + wideToUtf8(ctx.target.filePath));
                    }
                }
                if (isTransientDropPathLower(pathLower)
                        && fileExists && !ctx.signature.isValid) {
                    return makeHit(ctx, "HIJACK.Desktop.ContextMenuAd",
                            "Untrusted Desktop Context Menu from Temporary Drop Directory", "hijack", Severity::High,
                            "Desktop context menu '" + ctx.target.displayName
                                    + "' runs unsigned binary from temporary drop path: " + wideToUtf8(ctx.target.filePath));
                }
            }
            return std::nullopt;
        }

        // 10f. Fake Desktop NameSpace Icon (undeletable ad/shopping/game icons via Explorer\Desktop\NameSpace)
        if (metaLow.find("desktop_namespace") != std::string::npos) {
            std::string clsidLow;
            if (auto pos = metaLow.find("clsid="); pos != std::string::npos) {
                clsidLow = metaLow.substr(pos + 6);
                if (auto semi = clsidLow.find(';'); semi != std::string::npos) {
                    clsidLow = clsidLow.substr(0, semi);
                }
            }
            if (!clsidLow.empty() && isInListLower(ctx.rules.protectedDesktopNamespacesLower, clsidLow)) {
                return std::nullopt;
            }
            for (const auto &signer : allSigners) {
                const std::string sLow = toLowerAscii(signer);
                for (const auto &r : ctx.rules.pupSigners) {
                    if (!r.matchContainsLower.empty() && sLow.find(r.matchContainsLower) != std::string::npos) {
                        return makeHit(ctx, "HIJACK.Desktop.FakeNamespaceIcon",
                                "Fake Undeletable Desktop Icon (PUP NameSpace CLSID)", "hijack", Severity::High,
                                "Desktop NameSpace " + clsidLow + " ('" + ctx.target.displayName
                                        + "') loads PUP-signed binary: " + wideToUtf8(ctx.target.filePath)
                                        + " (" + signer + ").");
                    }
                }
            }
            if (containsAnyLower(cmdLow, ctx.rules.maliciousUrlShortcutPatternsLower)) {
                return makeHit(ctx, "HIJACK.Desktop.FakeNamespaceIcon",
                        "Fake Undeletable Desktop Promotional Icon (NameSpace CLSID)", "hijack", Severity::High,
                        "Desktop NameSpace " + clsidLow + " launches promotional URL: "
                                + wideToUtf8(ctx.target.commandLine));
            }
            if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted
                    && isTransientDropPathLower(pathLower)
                    && fileExists && !ctx.signature.isValid) {
                return makeHit(ctx, "HIJACK.Desktop.FakeNamespaceIcon",
                        "Untrusted Fake Desktop Icon (NameSpace CLSID)", "hijack", Severity::High,
                        "Desktop NameSpace " + clsidLow + " points to unsigned binary in temporary drop directory: "
                                + wideToUtf8(ctx.target.filePath));
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    // -------------------------------------------------------------------------
    // 9. AMSI Registry Tampering & High-Frequency Burst Modification Defense
    // -------------------------------------------------------------------------
    if (kind == TargetKind::AmsiTamper) {
        const std::string metaLow = toLowerAscii(wideToUtf8(ctx.target.extraMeta));
        const std::string valLow = toLowerAscii(wideToUtf8(ctx.target.extraValueName));
        const std::string cmdLow = toLowerAscii(wideToUtf8(ctx.target.commandLine));

        if (metaLow == "amsi_burst_tamper") {
            return makeHit(ctx, "HIJACK.Amsi.BurstTamper",
                    "High-Frequency AMSI Registry Tampering Burst Detected", "hijack", Severity::High,
                    "Abnormal burst of rapid AMSI registry modifications detected on "
                            + wideToUtf8(ctx.target.extraLocation) + " (" + wideToUtf8(ctx.target.commandLine) + ").");
        }

        if (metaLow == "amsi_disabled" || (valLow == "amsienable" && cmdLow == "0")) {
            return makeHit(ctx, "HIJACK.Amsi.WshDisabled",
                    "AMSI Script Scanning Disabled via Registry (AmsiEnable=0)", "hijack", Severity::High,
                    "Windows Script Host AMSI scanning was disabled (AmsiEnable=0) at "
                            + wideToUtf8(ctx.target.extraLocation) + ".");
        }

        if (metaLow == "per_user_clsid_override") {
            return makeHit(ctx, "HIJACK.Amsi.ComOverride",
                    "Per-User COM Override Hijacking System AMSI Provider", "hijack", Severity::High,
                    "User hive COM CLSID override intercepts system AMSI Provider at "
                            + wideToUtf8(ctx.target.extraLocation) + " -> " + wideToUtf8(ctx.target.commandLine));
        }

        // Registered HKLM AMSI\Providers\{CLSID} validation
        for (const auto &signer : allSigners) {
            const std::string sLow = toLowerAscii(signer);
            for (const auto &r : ctx.rules.pupSigners) {
                if (sLow.find(r.matchContainsLower) != std::string::npos) {
                    return makeHit(ctx, "HIJACK.Amsi.PupProvider",
                            "PUP-Signed DLL Registered as AMSI Provider", "hijack", Severity::High,
                            "AMSI Provider " + wideToUtf8(ctx.target.extraMeta) + " loads PUP-signed binary: "
                                    + wideToUtf8(ctx.target.filePath) + " (" + signer + ").");
                }
            }
        }
        if (!ctx.isMicrosoftSigned && !ctx.signatureTrusted) {
            const bool suspPath = containsAnyLower(pathLower, ctx.rules.suspiciousDriverPathFragmentsLower);
            const bool unsignedFile = fileExists && !ctx.signature.isValid;
            if (suspPath || unsignedFile) {
                return makeHit(ctx, "HIJACK.Amsi.UntrustedProvider",
                        "Untrusted / Rogue AMSI Provider Registered", "hijack", Severity::High,
                        "AMSI Provider " + wideToUtf8(ctx.target.extraMeta) + " points to untrusted binary: "
                                + wideToUtf8(ctx.target.filePath) + " (" + ctx.signature.statusText + ").");
            }
        }
        return std::nullopt;
    }

    return std::nullopt;
}

} // namespace zeropup
