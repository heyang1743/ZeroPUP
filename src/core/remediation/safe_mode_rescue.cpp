#include "core/remediation/safe_mode_rescue.h"
#include "common/hardening.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "common/sha256.h"
#include "core/remediation/cleaner.h"
#include "core/security/tamper_auth.h"
#include "guard/service_host.h"

#include <algorithm>
#include <filesystem>
#include <unordered_set>

namespace zeropup {

namespace {

ProcessRunResult defaultRunProcess(const std::wstring &exePath, const std::wstring &args)
{
    ProcessRunResult res;
    SECURITY_ATTRIBUTES sa {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        return res;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi {};
    std::wstring cmdLine = L"\"" + exePath + L"\" " + args;
    if (!CreateProcessW(exePath.c_str(), cmdLine.data(), nullptr, nullptr, TRUE,
                CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hRead);
        CloseHandle(hWrite);
        return res;
    }
    res.launched = true;
    CloseHandle(hWrite);

    std::string captured;
    char buf[1024];
    DWORD bytesRead = 0;
    const ULONGLONG deadline = GetTickCount64() + 8000ULL;
    while (GetTickCount64() < deadline) {
        DWORD avail = 0;
        if (!PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr)) {
            break;
        }
        if (avail > 0) {
            if (!ReadFile(hRead, buf, sizeof(buf), &bytesRead, nullptr) || bytesRead == 0) {
                break;
            }
            captured.append(buf, bytesRead);
            if (captured.size() > 65536) break;
        } else {
            if (WaitForSingleObject(pi.hProcess, 40) == WAIT_OBJECT_0) {
                // Drain remaining bytes
                while (PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                    if (!ReadFile(hRead, buf, sizeof(buf), &bytesRead, nullptr) || bytesRead == 0) break;
                    captured.append(buf, bytesRead);
                    if (captured.size() > 65536) break;
                }
                break;
            }
        }
    }

    if (WaitForSingleObject(pi.hProcess, 1000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &res.exitCode);
    } else {
        TerminateProcess(pi.hProcess, 1);
        res.exitCode = WAIT_TIMEOUT;
    }

    CloseHandle(hRead);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    res.output = std::move(captured);
    return res;
}

bool defaultTriggerCleanReboot(const std::wstring &reason, std::string &outError)
{
    HANDLE hToken = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        TOKEN_PRIVILEGES tp {};
        if (LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(hToken);
    }

    // Native Windows 7 ~ Windows 11 API (0 Win8+ imports!)
    if (!InitiateSystemShutdownExW(
                nullptr,
                const_cast<LPWSTR>(reason.c_str()),
                3,      // 3-second clean flush grace period
                TRUE,   // force apps closed cleanly
                TRUE,   // reboot
                SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_SECURITYFIX | SHTDN_REASON_FLAG_PLANNED)) {
        outError = "InitiateSystemShutdownExW failed (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }
    return true;
}

std::wstring getSystemDriveRoot()
{
    wchar_t winDir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) >= 2) {
        return std::wstring(winDir, 2); // e.g. L"C:"
    }
    return L"C:";
}

bool probeKernelDeviceLinkExists(const wchar_t *deviceName)
{
    std::wstring path = std::wstring(L"\\\\.\\") + deviceName;
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return true;
    }
    return GetLastError() == ERROR_ACCESS_DENIED;
}

bool isCriticalSafeBootOsKeyLower(const std::string &nameLower)
{
    static const std::unordered_set<std::string> kOsSafeBoot = {
        "appinfo", "base", "boot bus extender", "boot file system", "cryptsvc",
        "dcomlaunch", "diskdrive", "dmadmin", "dmboot.sys", "dmio.sys", "dmload.sys",
        "eventlog", "file system", "filter", "helpSvc", "keyiso", "netlogon",
        "ntds", "pci configuration", "plugplay", "pnp filter", "power",
        "primary disk", "profsvc", "rpcss", "samss", "scsi class", "sermouse.sys",
        "sr.sys", "srservice", "system bus extender", "vds", "vga.sys", "vgasave.sys",
        "volsnap.sys", "wdsserver", "winmgmt", "wmiacpi.sys", "zeropupguardsvc"
    };
    return kOsSafeBoot.count(nameLower) > 0;
}

minijson::Value serializePlanPayload(const RescuePlan &plan)
{
    minijson::Value p = minijson::Value::object();
    p.set("version", plan.version);
    p.set("state", plan.state);
    p.set("created_at", plan.createdAt);
    p.set("armed_boot_id", static_cast<int64_t>(plan.armedBootId));
    p.set("attempts", plan.attempts);
    p.set("write_desktop_report", plan.writeDesktopReport);

    minijson::Value arr = minijson::Value::array();
    for (const auto &t : plan.targets) {
        minijson::Value o = minijson::Value::object();
        o.set("id", t.id);
        o.set("display_name", t.displayName);
        o.set("rule_id", t.ruleId);
        o.set("service_name", wideToUtf8(t.serviceName));
        o.set("file_path", wideToUtf8(t.filePath));
        arr.push(std::move(o));
    }
    p.set("targets", std::move(arr));
    return p;
}

} // namespace

bool SafeModeRescueManager::init(const std::wstring &planPath,
                                 const std::wstring &reportPath,
                                 SafeModeRescueHooks hooks)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_planPath = planPath;
    m_reportPath = reportPath;
    m_hooks = std::move(hooks);
    if (!m_hooks.processRunner) {
        m_hooks.processRunner = defaultRunProcess;
    }
    if (!m_hooks.rebootTrigger) {
        m_hooks.rebootTrigger = defaultTriggerCleanReboot;
    }
    loadPlanLocked();
    loadReportLocked();
    return true;
}

ProcessRunResult SafeModeRescueManager::runSystemTool(
        const std::wstring &toolName, const std::wstring &args) const
{
    wchar_t sysDir[MAX_PATH] = {};
    UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring full = (len > 0)
            ? (std::wstring(sysDir, len) + L"\\" + toolName)
            : toolName;
    return m_hooks.processRunner(full, args);
}

void SafeModeRescueManager::parseManageBdeOutput(
        const std::string &output, bool &outProtected, std::string &outDetail)
{
    outProtected = false;
    const std::string lower = toLowerAscii(output);

    // Explicit Protection ON indicators (English + Simplified/Traditional Chinese Windows)
    const bool enOn = (lower.find("protection on") != std::string::npos);
    const bool zhOn = (output.find("\xE4\xBF\x9D\xE6\x8A\xA4\xE5\xB7\xB2\xE5\x90\xAF\xE7\x94\xA8") != std::string::npos) // 保护已启用
            || (output.find("\xE4\xBF\x9D\xE6\x8A\xA4\xE5\xB7\xB2\xE5\xBC\x80\xE5\x90\xAF") != std::string::npos) // 保护已开启
            || (output.find("\xE4\xBF\x9D\xE8\xAD\xB7\xE5\xB7\xB2\xE9\x96\x8B\xE5\x95\x9F") != std::string::npos); // 保護已開啟

    const bool enOff = (lower.find("protection off") != std::string::npos)
            || (lower.find("protection suspended") != std::string::npos)
            || (lower.find("fully decrypted") != std::string::npos);
    const bool zhOff = (output.find("\xE4\xBF\x9D\xE6\x8A\xA4\xE5\xB7\xB2\xE5\x85\xB3\xE9\x97\xAD") != std::string::npos) // 保护已关闭
            || (output.find("\xE4\xBF\x9D\xE6\x8A\xA4\xE5\xB7\xB2\xE6\x8C\x82\xE8\xB5\xB7") != std::string::npos) // 保护已挂起
            || (output.find("\xE5\xAE\x8C\xE5\x85\xA8\xE8\xA7\xA3\xE5\xAF\x86") != std::string::npos); // 完全解密

    // OEM / Windows 10/11 Device Encryption encrypted volume (even if localized wording differs)
    const bool encryptedNotNone = (lower.find("aes 128") != std::string::npos
            || lower.find("aes 256") != std::string::npos
            || lower.find("xts-aes") != std::string::npos);

    if (enOn || zhOn) {
        outProtected = true;
        outDetail = "BitLocker protection is ON on system drive (48-digit recovery key risk in Safe Mode)";
        return;
    }
    if (enOff || zhOff) {
        outProtected = false;
        outDetail = "BitLocker protection is OFF or suspended";
        return;
    }
    if (encryptedNotNone) {
        // Fail-safe: encrypted cipher present and protection NOT confirmed off -> assume protected!
        outProtected = true;
        outDetail = "Encrypted BitLocker volume detected without confirmed Protection Off (fail-safe guard)";
        return;
    }
    outProtected = false;
    outDetail = "No active BitLocker protection detected";
}

std::vector<RescueTargetItem> SafeModeRescueManager::buildTargetsFromTracker(
        const PendingRebootTracker &tracker)
{
    std::vector<RescueTargetItem> out;
    for (const auto &e : tracker.list()) {
        if (e.status == "verified_cleaned") continue;
        RescueTargetItem item;
        item.id = e.id;
        item.displayName = e.displayName;
        item.ruleId = e.ruleId;
        item.serviceName = e.serviceName;
        item.filePath = e.filePath;
        if (!item.filePath.empty() || !item.serviceName.empty()) {
            out.push_back(std::move(item));
        }
    }
    return out;
}

bool SafeModeRescueManager::isTargetSafeForRescue(
        const RescueTargetItem &target,
        const RuleSnapshot &rules,
        std::string &outRefuseReason)
{
    if (target.filePath.empty() && target.serviceName.empty()) {
        outRefuseReason = "Empty target";
        return false;
    }

    if (!target.serviceName.empty()) {
        const std::string svcLow = toLowerAscii(wideToUtf8(target.serviceName));
        if (isCriticalSafeBootOsKeyLower(svcLow)) {
            outRefuseReason = "Protected Windows critical service: " + svcLow;
            return false;
        }
        for (const auto &crit : rules.criticalOsServicesLower) {
            if (svcLow == crit) {
                outRefuseReason = "Protected baseline OS service: " + svcLow;
                return false;
            }
        }
    }

    if (!target.filePath.empty()) {
        std::string reason;
        if (!Cleaner::canSafelyScheduleBootDelete(target.filePath, reason)) {
            outRefuseReason = reason;
            return false;
        }
        // Extra guardrail against deleting core Windows OS executables/kernels even if not on disk yet
        const std::string fnLow = toLowerAscii(wideToUtf8(
                std::filesystem::path(target.filePath).filename().wstring()));
        static const std::unordered_set<std::string> kCoreOsFiles = {
            "ntoskrnl.exe", "hal.dll", "winload.exe", "winload.efi", "bootmgr",
            "ci.dll", "ntdll.dll", "kernel32.dll", "kernelbase.dll", "lsass.exe",
            "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "explorer.exe",
            "zeropupguard.exe", "zeropupui.exe", "zeropuppopupblocker.exe"
        };
        if (kCoreOsFiles.count(fnLow) > 0) {
            outRefuseReason = "Protected core OS/ZeroPUP binary: " + fnLow;
            return false;
        }
    }

    return true;
}

std::vector<std::string> SafeModeRescueManager::detectRogueSafeBootEntries(
        const std::vector<RescueTargetItem> &targets,
        const RuleSnapshot &rules) const
{
    std::unordered_set<std::string> watchNames;
    for (const auto &t : targets) {
        if (!t.serviceName.empty()) {
            watchNames.insert(toLowerAscii(wideToUtf8(t.serviceName)));
        }
    }
    for (const auto &d : rules.suspiciousDriverNamesLower) {
        watchNames.insert(toLowerAscii(d));
        if (d.size() > 4 && d.ends_with(".sys")) {
            watchNames.insert(toLowerAscii(d.substr(0, d.size() - 4)));
        }
    }

    std::vector<std::string> found;
    HKEY hMin = nullptr;
    if (RegOpenKeyExW(m_hooks.safeBootRoot, m_hooks.safeBootMinimalSubkey.c_str(), 0,
                KEY_ENUMERATE_SUB_KEYS, &hMin) != ERROR_SUCCESS || !hMin) {
        return found;
    }

    DWORD idx = 0;
    wchar_t nameBuf[256] = {};
    for (;;) {
        DWORD len = 256;
        LONG rc = RegEnumKeyExW(hMin, idx++, nameBuf, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        const std::string keyName = wideToUtf8(std::wstring(nameBuf, len));
        const std::string low = toLowerAscii(keyName);
        if (isCriticalSafeBootOsKeyLower(low)) continue;
        if (watchNames.count(low) > 0) {
            found.push_back(keyName);
        }
    }
    RegCloseKey(hMin);
    return found;
}

void SafeModeRescueManager::stripRogueSafeBootEntries(const std::vector<std::string> &entries) const
{
    if (entries.empty()) return;
    HKEY hMin = nullptr;
    if (RegOpenKeyExW(m_hooks.safeBootRoot, m_hooks.safeBootMinimalSubkey.c_str(), 0,
                KEY_ALL_ACCESS, &hMin) != ERROR_SUCCESS || !hMin) {
        return;
    }
    for (const auto &entry : entries) {
        const std::string low = toLowerAscii(entry);
        if (isCriticalSafeBootOsKeyLower(low)) continue;
        const std::wstring sub = utf8ToWide(entry);
        if (RegDeleteTreeW(hMin, sub.c_str()) == ERROR_SUCCESS) {
            logWarn("SafeModeRescue", "Stripped rogue PUP entry from SafeBoot\\Minimal: " + entry);
        }
    }
    RegCloseKey(hMin);
}

SafeModePreflightReport SafeModeRescueManager::runPreflight(
        const PendingRebootTracker &tracker,
        const RuleSnapshot &rules) const
{
    SafeModePreflightReport rep;
    rep.isElevated = isProcessElevated();
    rep.alreadyInSafeMode = m_hooks.forceSafeModeForTest || TamperAuth::isWindowsSafeMode();

    auto targets = buildTargetsFromTracker(tracker);
    rep.pendingTargetsCount = targets.size();

    // 1. Check bcdedit availability (read-only enum)
    auto bcd = runSystemTool(L"bcdedit.exe", L"/enum {current}");
    rep.bcdeditAvailable = bcd.launched && (bcd.exitCode == 0);

    // 2. Check BitLocker status on system drive
    const std::wstring sysDrive = getSystemDriveRoot();
    auto bde = runSystemTool(L"manage-bde.exe", L"-status " + sysDrive);
    if (bde.launched && bde.exitCode == 0 && !bde.output.empty()) {
        parseManageBdeOutput(bde.output, rep.bitlockerProtected, rep.bitlockerStatusDetail);
    } else if (!bde.launched) {
        rep.bitlockerProtected = false;
        rep.bitlockerCheckUncertain = true;
        rep.bitlockerStatusDetail = "manage-bde.exe unavailable on this Windows edition";
    } else {
        rep.bitlockerProtected = false;
        rep.bitlockerCheckUncertain = true;
        rep.bitlockerStatusDetail = "Unable to query BitLocker status (requires Administrator/SYSTEM privilege)";
    }

    // 3. Detect active Ring-0 obstacles (tracker survivors + live known rootkit device links)
    for (const auto &e : tracker.list()) {
        if (e.ring0ResistanceDetected || e.status == "survived_reboot") {
            rep.activeRing0Obstacles.push_back(e.displayName + " (" + e.status + ")");
        }
    }
    if (!m_hooks.skipLiveRing0ProbeForTest) {
        static const wchar_t *kKnownRootkitDevices[] = {
            L"2345Base", L"2345NetFirewall", L"2345Protect", L"RC_SAFE_DRV", L"udwnapi"
        };
        for (const wchar_t *dev : kKnownRootkitDevices) {
            if (probeKernelDeviceLinkExists(dev)) {
                rep.activeRing0Obstacles.push_back(std::string("Active Ring-0 device \\\\.\\") + wideToUtf8(dev));
            }
        }
    }

    // 4. Detect any targeted PUP driver lurking in SafeBoot\Minimal
    rep.rogueSafeBootEntries = detectRogueSafeBootEntries(targets, rules);

    if (rep.alreadyInSafeMode) {
        rep.canArmWithoutAck = false;
        rep.blockingReason = "Windows is already booted in Safe Mode";
    } else if (!rep.bcdeditAvailable) {
        rep.canArmWithoutAck = false;
        rep.blockingReason = "bcdedit.exe unavailable or insufficient privilege (requires LocalSystem/Admin)";
    } else if (rep.bitlockerProtected) {
        rep.canArmWithoutAck = false;
        rep.blockingReason = "BitLocker is enabled on system drive; requires explicit user acknowledgement of 48-digit recovery key";
    } else {
        rep.canArmWithoutAck = true;
    }

    return rep;
}

bool SafeModeRescueManager::registerTempSafeBootServiceKey() const
{
    const std::wstring keyPath = m_hooks.safeBootMinimalSubkey + L"\\" + kServiceName;
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(m_hooks.safeBootRoot, keyPath.c_str(), 0, nullptr, 0,
                KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS || !hKey) {
        return false;
    }
    const wchar_t *val = L"Service";
    const LONG rc = RegSetValueExW(hKey, nullptr, 0, REG_SZ,
            reinterpret_cast<const BYTE *>(val),
            static_cast<DWORD>((wcslen(val) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

bool SafeModeRescueManager::removeTempSafeBootServiceKey() const
{
    HKEY hMin = nullptr;
    if (RegOpenKeyExW(m_hooks.safeBootRoot, m_hooks.safeBootMinimalSubkey.c_str(), 0,
                KEY_ALL_ACCESS, &hMin) != ERROR_SUCCESS || !hMin) {
        return true; // Already absent
    }
    const LONG rc = RegDeleteTreeW(hMin, kServiceName);
    RegCloseKey(hMin);
    return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
}

bool SafeModeRescueManager::clearSafeBootBcdWithRetries(bool &outVerified) const
{
    outVerified = false;
    bool deleted = false;
    for (int attempt = 0; attempt < 3; ++attempt) {
        auto rc = runSystemTool(L"bcdedit.exe", L"/deletevalue {current} safeboot");
        if (rc.launched && rc.exitCode == 0) {
            deleted = true;
            break;
        }
        Sleep(100);
    }

    auto verify = runSystemTool(L"bcdedit.exe", L"/enum {current}");
    if (verify.launched && verify.exitCode == 0) {
        const std::string low = toLowerAscii(verify.output);
        outVerified = (low.find("safeboot") == std::string::npos);
        if (outVerified) {
            deleted = true;
        }
    }
    return deleted;
}

bool SafeModeRescueManager::armRescue(
        const std::vector<RescueTargetItem> &targets,
        const PendingRebootTracker &tracker,
        const RuleSnapshot &rules,
        bool acknowledgeBitLocker,
        bool writeDesktopReport,
        bool triggerReboot,
        std::string &outError)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto preflight = runPreflight(tracker, rules);
    if (preflight.alreadyInSafeMode) {
        outError = "System is already running in Safe Mode";
        return false;
    }
    if (!preflight.bcdeditAvailable) {
        outError = "bcdedit.exe unavailable or access denied";
        return false;
    }
    if (preflight.bitlockerProtected && !acknowledgeBitLocker) {
        outError = "Blocked by BitLocker Zero-Lockout guard: system drive has BitLocker protection ON. "
                   "Back up your 48-digit recovery key (or suspend BitLocker) and acknowledge before arming.";
        return false;
    }

    // Filter targets through strict OS-critical safety guardrails
    std::vector<RescueTargetItem> safeTargets;
    for (const auto &t : targets) {
        std::string refuse;
        if (isTargetSafeForRescue(t, rules, refuse)) {
            safeTargets.push_back(t);
        } else {
            logWarn("SafeModeRescue", "Skipped unsafe rescue target '" + t.displayName + "': " + refuse);
        }
    }
    if (safeTargets.empty()) {
        outError = "No eligible stubborn PUP targets to queue for Safe Mode rescue";
        return false;
    }

    // Strip any rogue PUP entries hiding inside SafeBoot\Minimal before arming
    auto rogueEntries = detectRogueSafeBootEntries(safeTargets, rules);
    stripRogueSafeBootEntries(rogueEntries);

    // 1. Seal rescue_plan.json first
    m_plan = RescuePlan{};
    m_plan.version = 1;
    m_plan.state = "armed";
    m_plan.createdAt = currentTimestamp();
    m_plan.armedBootId = PendingRebootTracker::queryKernelBootId();
    m_plan.attempts = 0;
    m_plan.writeDesktopReport = writeDesktopReport;
    m_plan.targets = std::move(safeTargets);
    if (!savePlanLocked()) {
        outError = "Failed to seal rescue_plan.json";
        return false;
    }

    // 2. Temporarily register ZeroPUPGuardSvc under SafeBoot\Minimal so LocalSystem runs before logon
    if (!registerTempSafeBootServiceKey()) {
        m_plan.state = "failed";
        savePlanLocked();
        outError = "Failed to register temporary SafeBoot\\Minimal\\ZeroPUPGuardSvc key";
        return false;
    }

    // 3. Arm Windows Safe Mode Minimal via bcdedit and verify readback
    auto setRc = runSystemTool(L"bcdedit.exe", L"/set {current} safeboot minimal");
    if (!setRc.launched || setRc.exitCode != 0) {
        removeTempSafeBootServiceKey();
        m_plan.state = "failed";
        savePlanLocked();
        outError = "bcdedit /set {current} safeboot minimal failed (exit="
                + std::to_string(setRc.exitCode) + ")";
        return false;
    }

    logInfo("SafeModeRescue", "Tier 3 Safe Mode rescue ARMED for "
            + std::to_string(m_plan.targets.size()) + " target(s)");

    if (triggerReboot) {
        std::string rebErr;
        if (!m_hooks.rebootTrigger(
                L"ZeroPUP Tier 3: Rebooting into Safe Mode to remove stubborn PUP drivers...",
                rebErr)) {
            // Roll back immediately if reboot could not be scheduled so user isn't surprised on next manual boot
            bool dummyVerified = false;
            clearSafeBootBcdWithRetries(dummyVerified);
            removeTempSafeBootServiceKey();
            m_plan.state = "failed";
            savePlanLocked();
            outError = "Failed to trigger clean reboot (" + rebErr + "); rolled back safeboot flag cleanly";
            return false;
        }
    }
    return true;
}

bool SafeModeRescueManager::cancelArmedRescue(std::string &outError)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    bool verified = false;
    clearSafeBootBcdWithRetries(verified);
    removeTempSafeBootServiceKey();
    m_plan.state = "cancelled";
    savePlanLocked();
    if (!verified) {
        outError = "Cleared SafeBoot key, but could not verify bcdedit enum output";
    }
    logInfo("SafeModeRescue", "Cancelled armed Tier 3 Safe Mode rescue and cleared safeboot flag");
    return true;
}

bool SafeModeRescueManager::executeInSafeModeIfArmed(
        QuarantineVault &vault,
        const RuleSnapshot &rules,
        RescueReport &outReport)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const bool inSafe = m_hooks.forceSafeModeForTest || TamperAuth::isWindowsSafeMode();
    if (!inSafe) {
        return false;
    }
    if (m_plan.state != "armed" || m_plan.attempts != 0 || m_plan.targets.empty()) {
        // Still make sure no leftover temp SafeBoot service key remains
        removeTempSafeBootServiceKey();
        return false;
    }

    logWarn("SafeModeRescue", "=== Entering Tier 3 Safe Mode Automated Zero-Lockout Rescue ===");

    // =========================================================================
    // STEP 0 (ABSOLUTE ZERO-LOCKOUT INVARIANT):
    // Clear bcdedit safeboot flag + remove temp SafeBoot\Minimal\ZeroPUPGuardSvc
    // + atomically persist state="executing", attempts=1 BEFORE touching ANY target!
    // =========================================================================
    bool bcdVerified = false;
    const bool bcdCleared = clearSafeBootBcdWithRetries(bcdVerified);
    removeTempSafeBootServiceKey();
    m_plan.state = "executing";
    m_plan.attempts = 1;
    savePlanLocked();

    RescueReport rep;
    rep.executedAt = currentTimestamp();
    rep.safeModeClearedFirst = bcdCleared;
    rep.bcdDeleteVerified = bcdVerified;

    // =========================================================================
    // STEP 1: Execute offline rootkit-free cleanup for each sealed target
    // =========================================================================
    for (const auto &t : m_plan.targets) {
        RescueItemOutcome item;
        item.displayName = t.displayName;
        item.ruleId = t.ruleId;
        item.serviceName = t.serviceName;
        item.filePath = t.filePath;

        std::string refuse;
        if (!isTargetSafeForRescue(t, rules, refuse)) {
            item.success = false;
            item.detail = "Refused by Safe Mode OS guardrail: " + refuse;
            ++rep.failedCount;
            rep.items.push_back(std::move(item));
            continue;
        }

        bool fileOk = true;
        bool svcOk = true;
        std::vector<std::string> notes;

        if (!t.filePath.empty()) {
            std::error_code ec;
            if (std::filesystem::exists(t.filePath, ec)) {
                DetectionHit hit;
                hit.id = t.id;
                hit.displayName = t.displayName;
                hit.ruleId = t.ruleId;
                hit.filePath = t.filePath;
                hit.targetKind = TargetKind::KernelDriver;
                std::string qErr;
                if (auto q = vault.quarantineFileCopySnapshot(hit, qErr)) {
                    item.quarantineId = q->id;
                    notes.push_back("backed up to Quarantine " + q->id);
                }
                SetFileAttributesW(t.filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (DeleteFileW(t.filePath.c_str())) {
                    notes.push_back("deleted file in Safe Mode");
                } else {
                    fileOk = false;
                    notes.push_back("DeleteFileW failed (err=" + std::to_string(GetLastError()) + ")");
                }
            } else {
                notes.push_back("file already absent");
            }
        }

        if (!t.serviceName.empty()) {
            HKEY hSvcs = nullptr;
            if (RegOpenKeyExW(m_hooks.servicesRoot, m_hooks.servicesSubkey.c_str(), 0,
                        KEY_ALL_ACCESS, &hSvcs) == ERROR_SUCCESS && hSvcs) {
                LONG rc = RegDeleteTreeW(hSvcs, t.serviceName.c_str());
                RegCloseKey(hSvcs);
                if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) {
                    notes.push_back("removed service key " + wideToUtf8(t.serviceName));
                } else {
                    svcOk = false;
                    notes.push_back("RegDeleteTreeW service failed (rc=" + std::to_string(rc) + ")");
                }
            }
            stripRogueSafeBootEntries({ wideToUtf8(t.serviceName) });
        }

        item.success = fileOk && svcOk;
        for (size_t i = 0; i < notes.size(); ++i) {
            if (i) item.detail += "; ";
            item.detail += notes[i];
        }
        if (item.success) ++rep.succeededCount;
        else ++rep.failedCount;
        rep.items.push_back(std::move(item));
    }

    rep.summary = "Tier 3 Safe Mode Rescue completed: "
            + std::to_string(rep.succeededCount) + " removed, "
            + std::to_string(rep.failedCount) + " failed (Step 0 safeboot cleared="
            + (rep.safeModeClearedFirst ? "yes" : "no") + ")";

    // =========================================================================
    // STEP 2: Persist battle report, write Desktop summary, mark completed & reboot to Normal Windows
    // =========================================================================
    m_lastReport = rep;
    saveReportLocked();

    if (m_plan.writeDesktopReport) {
        writeDesktopBattleReport(rep);
    }

    m_plan.state = "completed";
    savePlanLocked();
    outReport = rep;

    logInfo("SafeModeRescue", rep.summary);

    std::string rebErr;
    m_hooks.rebootTrigger(
            L"ZeroPUP Tier 3 Safe Mode cleanup completed. Returning to normal Windows desktop...",
            rebErr);
    return true;
}

void SafeModeRescueManager::reconcileNormalBootCleanup()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (TamperAuth::isWindowsSafeMode()) return;
    removeTempSafeBootServiceKey();
}

void SafeModeRescueManager::writeDesktopBattleReport(const RescueReport &rep) const
{
    std::string text;
    text += "\xEF\xBB\xBF"; // UTF-8 BOM for Windows Notepad on Win7~Win11
    text += "============================================================\r\n";
    text += "  ZeroPUP Tier 3 安全模式强力清除战报\r\n";
    text += "============================================================\r\n";
    text += "执行时间: " + rep.executedAt + "\r\n";
    text += "Step 0 防锁死引导清除: " + std::string(rep.safeModeClearedFirst ? "成功" : "异常")
            + " (回读校验: " + (rep.bcdDeleteVerified ? "已确认恢复正常引导" : "未校验") + ")\r\n";
    text += "清理结果: 成功 " + std::to_string(rep.succeededCount)
            + " 项, 失败 " + std::to_string(rep.failedCount) + " 项\r\n";
    text += "------------------------------------------------------------\r\n";
    for (size_t i = 0; i < rep.items.size(); ++i) {
        const auto &it = rep.items[i];
        text += "[" + std::to_string(i + 1) + "] " + (it.success ? "[已清除] " : "[失败] ")
                + it.displayName + " (" + it.ruleId + ")\r\n";
        if (!it.filePath.empty()) text += "    文件: " + wideToUtf8(it.filePath) + "\r\n";
        if (!it.serviceName.empty()) text += "    服务: " + wideToUtf8(it.serviceName) + "\r\n";
        if (!it.quarantineId.empty()) text += "    隔离备份 ID: " + it.quarantineId + "\r\n";
        text += "    详情: " + it.detail + "\r\n";
    }
    text += "============================================================\r\n";

    if (!m_hooks.desktopReportDirOverride.empty()) {
        writeFileUtf8Atomic(
                (std::filesystem::path(m_hooks.desktopReportDirOverride)
                        / L"ZeroPUP_SafeMode_Rescue_Report.txt").wstring(),
                text);
        return;
    }

    // Write to Public Desktop so it is visible to the logged-in user after returning to Normal Mode
    wchar_t pubBuf[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"PUBLIC", pubBuf, MAX_PATH) > 0) {
        std::filesystem::path pubDesk = std::filesystem::path(pubBuf) / L"Desktop";
        std::error_code ec;
        if (std::filesystem::exists(pubDesk, ec)) {
            writeFileUtf8Atomic((pubDesk / L"ZeroPUP_SafeMode_Rescue_Report.txt").wstring(), text);
            return;
        }
    }
    for (const auto &uf : enumerateActiveUserFolders()) {
        if (!uf.desktop.empty()) {
            writeFileUtf8Atomic(
                    (std::filesystem::path(uf.desktop) / L"ZeroPUP_SafeMode_Rescue_Report.txt").wstring(),
                    text);
            break;
        }
    }
}

bool SafeModeRescueManager::loadPlanLocked()
{
    m_plan = RescuePlan{};
    if (m_planPath.empty()) return false;
    std::string raw;
    if (!readFileUtf8(m_planPath, raw)) return false;

    minijson::Value root;
    if (!minijson::parse(raw, root) || !root.isObject()) return false;
    if (!root.contains("payload") || !root.get("payload").isObject()) return false;

    const std::string expectedHash = toLowerAscii(root.get("sha256").asString());
    const std::string payloadDump = root.get("payload").dump();
    const std::string actualHash = sha256Bytes(
            reinterpret_cast<const uint8_t *>(payloadDump.data()), payloadDump.size());
    if (expectedHash.empty() || expectedHash != actualHash) {
        logWarn("SafeModeRescue", "Rejected tampered rescue_plan.json (SHA-256 mismatch)");
        return false;
    }

    const auto &p = root.get("payload");
    m_plan.version = p.get("version").asInt(1);
    m_plan.state = p.get("state").asString("idle");
    m_plan.createdAt = p.get("created_at").asString();
    m_plan.armedBootId = static_cast<uint64_t>(std::max<int64_t>(0, p.get("armed_boot_id").asInt64(0)));
    m_plan.attempts = p.get("attempts").asInt(0);
    m_plan.writeDesktopReport = p.get("write_desktop_report").asBool(true);
    if (p.get("targets").isArray()) {
        for (const auto &v : p.get("targets").asArray()) {
            if (!v.isObject()) continue;
            RescueTargetItem t;
            t.id = v.get("id").asString();
            t.displayName = v.get("display_name").asString();
            t.ruleId = v.get("rule_id").asString();
            t.serviceName = utf8ToWide(v.get("service_name").asString());
            t.filePath = utf8ToWide(v.get("file_path").asString());
            m_plan.targets.push_back(std::move(t));
        }
    }
    return true;
}

bool SafeModeRescueManager::savePlanLocked() const
{
    if (m_planPath.empty()) return false;
    minijson::Value payload = serializePlanPayload(m_plan);
    const std::string pDump = payload.dump();
    const std::string digest = sha256Bytes(
            reinterpret_cast<const uint8_t *>(pDump.data()), pDump.size());

    minijson::Value wrapper = minijson::Value::object();
    wrapper.set("schema", "zeropup_rescue_plan_v1");
    wrapper.set("sha256", digest);
    wrapper.set("payload", std::move(payload));
    return writeFileUtf8Atomic(m_planPath, wrapper.dump());
}

bool SafeModeRescueManager::loadReportLocked()
{
    m_lastReport = RescueReport{};
    if (m_reportPath.empty()) return false;
    std::string raw;
    if (!readFileUtf8(m_reportPath, raw)) return false;

    minijson::Value r;
    if (!minijson::parse(raw, r) || !r.isObject()) return false;
    m_lastReport.executedAt = r.get("executed_at").asString();
    m_lastReport.safeModeClearedFirst = r.get("safe_mode_cleared_first").asBool(false);
    m_lastReport.bcdDeleteVerified = r.get("bcd_delete_verified").asBool(false);
    m_lastReport.succeededCount = r.get("succeeded_count").asInt(0);
    m_lastReport.failedCount = r.get("failed_count").asInt(0);
    m_lastReport.summary = r.get("summary").asString();
    if (r.get("items").isArray()) {
        for (const auto &v : r.get("items").asArray()) {
            if (!v.isObject()) continue;
            RescueItemOutcome o;
            o.displayName = v.get("display_name").asString();
            o.ruleId = v.get("rule_id").asString();
            o.serviceName = utf8ToWide(v.get("service_name").asString());
            o.filePath = utf8ToWide(v.get("file_path").asString());
            o.success = v.get("success").asBool(false);
            o.quarantineId = v.get("quarantine_id").asString();
            o.detail = v.get("detail").asString();
            m_lastReport.items.push_back(std::move(o));
        }
    }
    return true;
}

bool SafeModeRescueManager::saveReportLocked() const
{
    if (m_reportPath.empty()) return false;
    minijson::Value r = minijson::Value::object();
    r.set("executed_at", m_lastReport.executedAt);
    r.set("safe_mode_cleared_first", m_lastReport.safeModeClearedFirst);
    r.set("bcd_delete_verified", m_lastReport.bcdDeleteVerified);
    r.set("succeeded_count", m_lastReport.succeededCount);
    r.set("failed_count", m_lastReport.failedCount);
    r.set("summary", m_lastReport.summary);
    minijson::Value arr = minijson::Value::array();
    for (const auto &it : m_lastReport.items) {
        minijson::Value o = minijson::Value::object();
        o.set("display_name", it.displayName);
        o.set("rule_id", it.ruleId);
        o.set("service_name", wideToUtf8(it.serviceName));
        o.set("file_path", wideToUtf8(it.filePath));
        o.set("success", it.success);
        o.set("quarantine_id", it.quarantineId);
        o.set("detail", it.detail);
        arr.push(std::move(o));
    }
    r.set("items", std::move(arr));
    return writeFileUtf8Atomic(m_reportPath, r.dump());
}

RescuePlan SafeModeRescueManager::currentPlan() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_plan;
}

RescueReport SafeModeRescueManager::lastReport() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_lastReport;
}

bool SafeModeRescueManager::isArmed() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_plan.state == "armed";
}

} // namespace zeropup
