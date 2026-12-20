#include "common/hardening.h"
#include "common/ipc_protocol.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "common/self_defense.h"
#include "common/sha256.h"
#include "core/engines/engine_registry.h"
#include "core/inspect/assoc_resolver.h"
#include "core/remediation/allowlist.h"
#include "core/remediation/cleaner.h"
#include "core/remediation/pending_reboot_tracker.h"
#include "core/remediation/quarantine.h"
#include "core/remediation/safe_mode_rescue.h"
#include "core/rules/rule_store.h"
#include "core/scanner/scan_manager.h"
#include "core/scanner/system_enumerator.h"
#include "core/security/integrity_guard.h"
#include "core/security/system_hardening.h"
#include "core/security/tamper_auth.h"
#include "guard/fs_monitor.h"
#include "guard/proc_monitor.h"
#include "guard/registry_monitor.h"
#include "guard/rpc_server.h"
#include "guard/service_host.h"
#include "guard/win32_auth_dialog.h"
#include "ui_hash_pin.h"

#include <windows.h>
#include <psapi.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace zeropup {

namespace {

constexpr const char *kAppVersion = "1.1.8";

std::unordered_set<std::wstring> queryLoadedKernelDriverPathsLower()
{
    std::unordered_set<std::wstring> out;
    DWORD needed = 0;
    if (!EnumDeviceDrivers(nullptr, 0, &needed) || needed == 0) {
        return out;
    }
    std::vector<LPVOID> bases(needed / sizeof(LPVOID) + 16, nullptr);
    if (!EnumDeviceDrivers(bases.data(), static_cast<DWORD>(bases.size() * sizeof(LPVOID)), &needed)) {
        return out;
    }
    const size_t count = needed / sizeof(LPVOID);
    wchar_t pathBuf[MAX_PATH * 2] = {};
    for (size_t i = 0; i < count; ++i) {
        if (!bases[i]) continue;
        DWORD len = GetDeviceDriverFileNameW(bases[i], pathBuf, MAX_PATH * 2);
        if (len > 0) {
            std::wstring norm = toLowerWide(normalizeNtDevicePath(std::wstring(pathBuf, len)));
            if (!norm.empty()) out.insert(std::move(norm));
        }
    }
    return out;
}

uint64_t queryUnbiasedMs()
{
    ULONGLONG ticks100ns = 0;
    if (QueryUnbiasedInterruptTime(&ticks100ns)) {
        return ticks100ns / 10000ULL;
    }
    return GetTickCount64();
}

minijson::Value hitToJson(const DetectionHit &h)
{
    minijson::Value v = minijson::Value::object();
    v.set("id", h.id);
    v.set("target_kind", targetKindToString(h.targetKind));
    v.set("rule_id", h.ruleId);
    v.set("rule_name", h.ruleName);
    v.set("engine_name", h.engineName);
    v.set("category", h.category);
    v.set("severity", severityToString(h.severity));
    v.set("display_name", h.displayName);
    v.set("file_path", wideToUtf8(h.filePath));
    v.set("location", wideToUtf8(h.location));
    v.set("signer_name", h.signerName);
    v.set("signature_valid", h.signatureValid);
    v.set("sha256", h.sha256);
    v.set("evidence", h.evidence);
    v.set("pid", static_cast<int64_t>(h.pid));
    return v;
}

minijson::Value progressToJson(const ScanProgress &p)
{
    minijson::Value v = minijson::Value::object();
    v.set("running", p.running);
    v.set("cancelled", p.cancelled);
    v.set("mode", p.mode);
    v.set("total_items", static_cast<int64_t>(p.totalItems));
    v.set("scanned_items", static_cast<int64_t>(p.scannedItems));
    v.set("detections_count", static_cast<int64_t>(p.detectionsCount));
    v.set("current_item", p.currentItem);
    v.set("started_at", p.startedAt);
    v.set("finished_at", p.finishedAt);
    return v;
}

minijson::Value eventToJson(const GuardEvent &e)
{
    minijson::Value v = minijson::Value::object();
    v.set("id", e.id);
    v.set("timestamp", e.timestamp);
    v.set("source", e.source);
    v.set("action_taken", e.actionTaken);
    v.set("hit", hitToJson(e.hit));
    return v;
}

minijson::Value tamperEventToJson(const TamperEvent &t)
{
    minijson::Value v = minijson::Value::object();
    v.set("id", t.id);
    v.set("timestamp", t.timestamp);
    v.set("kind", t.kind);
    v.set("target", t.target);
    v.set("details", t.details);
    return v;
}

struct GuardConfig {
    bool protectionEnabled = true;
    bool fsMonitorEnabled = true;
    bool procMonitorEnabled = true;
    bool regMonitorEnabled = true;
    bool selfDefenseEnabled = true;
    uint64_t pausedUntilTick = 0;
    std::vector<std::wstring> watchedDirs;
};

class GuardDaemon
{
public:
    explicit GuardDaemon(bool serviceMode)
        : m_serviceMode(serviceMode),
          m_engines(m_rules, m_allowlist),
          m_scanner(m_engines),
          m_cleaner(m_quarantine)
    {
    }

    ~GuardDaemon()
    {
        stopSuspendDetector();
    }

    bool init()
    {
        m_dataDir = getDataDir();
        m_installDir = getExecutableDir();
        Logger::instance().init((std::filesystem::path(m_dataDir) / L"guard.log").wstring());
        logInfo("GuardDaemon", std::string("Starting ZeroPUPGuard v") + kAppVersion
                        + (m_serviceMode ? " [LocalSystem service]" : " [debug foreground]"));

        std::string err;
        m_rulesDir = getRulesDir();
        if (!m_rules.loadFromDirectory(m_rulesDir, err)) {
            logWarn("GuardDaemon", "Rule load warning: " + err);
        }

        m_allowlistPath = (std::filesystem::path(m_dataDir) / L"allowlist.json").wstring();
        m_allowlist.load(m_allowlistPath);
        m_quarantine.init((std::filesystem::path(m_dataDir) / L"Quarantine").wstring());

        m_configPath = (std::filesystem::path(m_dataDir) / L"guard_config.json").wstring();
        loadConfig();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            saveConfigLocked();
        }

        // v1.1.5 Zero-Trust Challenge/PIN Auth store + trusted binary SHA-256 baseline
        m_tamperAuthPath = (std::filesystem::path(m_dataDir) / L"tamper_auth.json").wstring();
        if (!std::filesystem::exists(m_tamperAuthPath)) {
            writeFileUtf8Atomic(m_tamperAuthPath, "{\n  \"version\": 1,\n  \"enabled\": false\n}\n");
        }
        m_tamperAuth.load(m_tamperAuthPath);

        // v1.1.6 Cross-reboot Tier 2 cleanup ledger & startup post-reboot reconciliation
        m_rebootLedgerPath = (std::filesystem::path(m_dataDir) / L"pending_reboots.json").wstring();
        if (!std::filesystem::exists(m_rebootLedgerPath)) {
            writeFileUtf8Atomic(m_rebootLedgerPath, "{\n  \"version\": 1,\n  \"entries\": []\n}\n");
        }
        m_rebootTracker.load(m_rebootLedgerPath);
        reconcilePostRebootOnStartup();

        // v1.1.7.3 SYSTEM-locked Popup Blocker user rules vault
        m_popupUserRulesPath = (std::filesystem::path(m_dataDir) / L"popup_user_rules.json").wstring();
        if (!std::filesystem::exists(m_popupUserRulesPath)) {
            writeFileUtf8Atomic(m_popupUserRulesPath,
                    "{\"schema\":\"zeropup_popup_user_state_v1\",\"payload\":{\"version\":1,\"user_rules\":[],\"disabled_builtin_ids\":[],\"allow_rules\":[]}}\n");
        }

        // v1.1.8 Tier 3 Safe Mode Automated Zero-Lockout Rescue
        m_rescuePlanPath = (std::filesystem::path(m_dataDir) / L"rescue_plan.json").wstring();
        m_rescueReportPath = (std::filesystem::path(m_dataDir) / L"last_rescue_report.json").wstring();
        m_rescue.init(m_rescuePlanPath, m_rescueReportPath);
        if (m_serviceMode && TamperAuth::isWindowsSafeMode() && m_rescue.isArmed()) {
            RescueReport rep;
            if (m_rescue.executeInSafeModeIfArmed(m_quarantine, m_rules.snapshot(), rep)) {
                m_shutdownRequested.store(true);
            }
        } else {
            m_rescue.reconcileNormalBootCleanup();
        }

        TrustedClientBaseline clientBaseline;
        clientBaseline.expectedGuardPath = normalizePath(
                (std::filesystem::path(m_installDir) / L"ZeroPUPGuard.exe").wstring());
        clientBaseline.expectedGuardSha256 = sha256File(clientBaseline.expectedGuardPath);
        clientBaseline.expectedUiPath = normalizePath(
                (std::filesystem::path(m_installDir) / L"ZeroPUPUI.exe").wstring());
        if (kHasCompileTimeUiHashPin && kPinnedUiSha256 && std::strlen(kPinnedUiSha256) == 64) {
            clientBaseline.expectedUiSha256 = kPinnedUiSha256;
            m_uiHashCompileTimePinned = true;
        } else {
            // Headless-only build fallback when ZeroPUPUI was not built alongside ZeroPUPGuard
            clientBaseline.expectedUiSha256 = sha256File(clientBaseline.expectedUiPath);
            m_uiHashCompileTimePinned = false;
        }
        clientBaseline.expectedPopupBlockerPath = normalizePath(
                (std::filesystem::path(m_installDir) / L"ZeroPUPPopupBlocker.exe").wstring());
        if (kHasCompileTimePopupBlockerHashPin && kPinnedPopupBlockerSha256
                && std::strlen(kPinnedPopupBlockerSha256) == 64) {
            clientBaseline.expectedPopupBlockerSha256 = kPinnedPopupBlockerSha256;
        } else {
            clientBaseline.expectedPopupBlockerSha256 = sha256File(clientBaseline.expectedPopupBlockerPath);
        }
        m_rpc.setTrustedBaseline(clientBaseline);
        logInfo("GuardDaemon", "Sealed trusted RPC client baseline: UI="
                + (clientBaseline.expectedUiSha256.empty()
                        ? std::string("missing")
                        : clientBaseline.expectedUiSha256.substr(0, 12))
                + " PopupBlocker="
                + (clientBaseline.expectedPopupBlockerSha256.empty()
                        ? std::string("missing")
                        : clientBaseline.expectedPopupBlockerSha256.substr(0, 12))
                + (m_uiHashCompileTimePinned ? " [compile-time pinned]" : " [runtime fallback]"));

        sealAllProtectedFiles();
        return true;
    }

    void run(const std::atomic<bool> &externalStop)
    {
        applySelfDefense();
        applyMonitors();

        m_rpc.start(kPipeName,
                [this](const std::string &method, const minijson::Value &params,
                        const RpcCallerIdentity &caller,
                        int &errCode, std::string &errMsg) {
                    return handleRpc(method, params, caller, errCode, errMsg);
                });

        uint64_t lastIntegrityCheck = GetTickCount64();

        while (!externalStop.load() && !m_shutdownRequested.load()) {
            bool needReapply = false;
            bool needRelock = false;
            bool selfDef = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                const uint64_t nowTick = GetTickCount64();
                if (m_maintenanceUnlocked && m_maintenanceUnlockUntilTick != 0
                        && nowTick >= m_maintenanceUnlockUntilTick) {
                    m_maintenanceUnlocked = false;
                    m_maintenanceUnlockUntilTick = 0;
                    needRelock = true;
                }
                selfDef = m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
                if (m_config.pausedUntilTick != 0 && nowTick >= m_config.pausedUntilTick) {
                    m_config.pausedUntilTick = 0;
                    m_config.protectionEnabled = true;
                    needReapply = true;
                }
            }
            if (needRelock) {
                logInfo("GuardDaemon", "Maintenance window expired; automatically re-locking Self-Defense");
                applySelfDefense();
            }
            if (needReapply) {
                applyMonitors();
            }

            // Periodic IntegrityGuard verification & self-healing (every 3 seconds)
            const uint64_t now = GetTickCount64();
            if (selfDef && (now - lastIntegrityCheck) >= 3000ULL) {
                lastIntegrityCheck = now;
                std::vector<TamperEvent> healed;
                {
                    std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                    bool stillSelfDef = false;
                    {
                        std::lock_guard<std::mutex> lock(m_mutex);
                        stillSelfDef = m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
                    }
                    if (stillSelfDef) {
                        healed = m_integrity.verifyAndHeal();
                    }
                }
                for (auto &ev : healed) {
                    recordTamperEvent(std::move(ev));
                }
            }

            Sleep(250);
        }

        stopSuspendDetector();
        m_fsMonitor.stop();
        m_procMonitor.stop();
        m_regMonitor.stop();
        m_scanner.cancel();
        m_rpc.stop();

        // Keep Service DACL locked across normal OS reboots/shutdowns; only unlock when
        // maintenance unlock was authorized or Self-Defense was explicitly disabled.
        bool keepServiceLocked = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            keepServiceLocked = m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
        }
        if (m_serviceMode && !keepServiceLocked) {
            setServiceSelfDefenseLock(false, nullptr);
        }
        SelfDefense::setProcessProtected(false);
        logInfo("GuardDaemon", "ZeroPUPGuard stopped cleanly");
    }

private:
    void startSuspendDetector()
    {
        stopSuspendDetector();
        m_suspendRunning.store(true);
        m_suspendThread = std::thread([this]() {
            SelfDefense::setCurrentThreadProtected(true);
            uint64_t lastMs = queryUnbiasedMs();
            while (m_suspendRunning.load()) {
                Sleep(250);
                if (!m_suspendRunning.load()) break;
                uint64_t nowMs = queryUnbiasedMs();
                uint64_t delta = (nowMs > lastMs) ? (nowMs - lastMs) : 0;
                lastMs = nowMs;
                if (delta > 2000) {
                    TamperEvent ev;
                    ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                            + std::to_string(m_tamperSeq.fetch_add(1));
                    ev.timestamp = currentTimestamp();
                    ev.kind = "suspend_detected";
                    ev.target = "ZeroPUPGuard.exe";
                    ev.details = "Hostile process suspension detected (~" + std::to_string(delta)
                            + " ms freeze while OS remained awake).";
                    recordTamperEvent(std::move(ev));
                }
            }
        });
    }

    void stopSuspendDetector()
    {
        m_suspendRunning.store(false);
        if (m_suspendThread.joinable()) {
            m_suspendThread.join();
        }
    }

    void sealAllProtectedFiles()
    {
        std::filesystem::path rdir(m_rulesDir);
        m_integrity.sealFile("pup_rules.json", (rdir / L"pup_rules.json").wstring());
        m_integrity.sealFile("trusted_signers.json", (rdir / L"trusted_signers.json").wstring());
        m_integrity.sealFile("driver_baseline.json", (rdir / L"driver_baseline.json").wstring());
        m_integrity.sealFile("vulnerable_drivers.json", (rdir / L"vulnerable_drivers.json").wstring());
        m_integrity.sealFile("popup_rules.json", (rdir / L"popup_rules.json").wstring());
        m_integrity.sealFile("guard_config.json", m_configPath);
        m_integrity.sealFile("allowlist.json", m_allowlistPath);
        m_integrity.sealFile("tamper_auth.json", m_tamperAuthPath);
        m_integrity.sealFile("pending_reboots.json", m_rebootLedgerPath);
        m_integrity.sealFile("popup_user_rules.json", m_popupUserRulesPath);
        if (std::filesystem::exists(m_rescuePlanPath)) {
            m_integrity.sealFile("rescue_plan.json", m_rescuePlanPath);
        }
    }

    void reconcilePostRebootOnStartup()
    {
        const uint64_t curBootId = PendingRebootTracker::queryKernelBootId();
        const auto loadedDrivers = queryLoadedKernelDriverPathsLower();
        auto rep = m_rebootTracker.reconcileAfterReboot(curBootId, loadedDrivers);
        for (const auto &surv : rep.survivedEntries) {
            TamperEvent ev;
            ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                    + std::to_string(m_tamperSeq.fetch_add(1));
            ev.timestamp = currentTimestamp();
            ev.kind = "tier2_survived_reboot";
            ev.target = surv.filePath.empty() ? surv.displayName : wideToUtf8(surv.filePath);
            ev.details = "Stubborn driver/file '" + surv.displayName + "' survived reboot ("
                    + surv.details + ").";
            recordTamperEvent(std::move(ev));
        }
    }

    void recordTier2RemediationOutcome(const DetectionHit &hit, const RemediationResult &r)
    {
        if (r.rebootRequired || r.ring0ResistanceDetected) {
            std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
            m_rebootTracker.recordPending(hit, r.ring0ResistanceDetected,
                    r.ring0ResistanceDetected && !r.resistanceReason.empty()
                            ? r.resistanceReason
                            : r.summary);
            m_integrity.refreshSeal("pending_reboots.json");
        }
        if (r.ring0ResistanceDetected) {
            TamperEvent ev;
            ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                    + std::to_string(m_tamperSeq.fetch_add(1));
            ev.timestamp = currentTimestamp();
            ev.kind = "ring0_queue_tamper";
            ev.target = hit.filePath.empty() ? hit.displayName : wideToUtf8(hit.filePath);
            ev.details = "Active Ring-0 driver resisted Tier 2 cleanup on '" + hit.displayName
                    + "': " + r.resistanceReason;
            recordTamperEvent(std::move(ev));
        }
    }

public:
    void handlePreshutdownFinalCheck()
    {
        std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
        const int count = m_rebootTracker.reapplyPendingAtPreshutdown();
        if (count > 0) {
            m_integrity.refreshSeal("pending_reboots.json");
        }
    }

private:

    void recordTamperEvent(TamperEvent ev)
    {
        logWarn("SelfDefense", "[" + ev.kind + "] " + ev.details);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_tamperEvents.insert(m_tamperEvents.begin(), ev);
            if (m_tamperEvents.size() > 100) {
                m_tamperEvents.resize(100);
            }
        }
        m_rpc.broadcastNotification("event.tamperAlert", tamperEventToJson(ev));
    }

    void applySelfDefense()
    {
        bool enabled = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            enabled = m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
        }

        SelfDefense::setProcessProtected(enabled);
        if (m_serviceMode) {
            setServiceSelfDefenseLock(enabled, nullptr);
        }

        // Only lock Program Files install dir when actually running from Program Files
        if (m_serviceMode && isRunningFromProgramFiles()) {
            if (SelfDefense::setDirectoryHardened(m_installDir, enabled, true, nullptr)) {
                m_installDirProtected.store(enabled);
            }
        } else {
            m_installDirProtected.store(false);
        }

        // Lock C:\ProgramData\ZeroPUP when running as LocalSystem service
        if (m_serviceMode) {
            if (SelfDefense::setDirectoryHardened(m_dataDir, enabled, false, nullptr)) {
                m_dataDirProtected.store(enabled);
            }
        } else {
            m_dataDirProtected.store(false);
        }

        if (enabled) {
            sealAllProtectedFiles();
            startSuspendDetector();
        } else {
            stopSuspendDetector();
        }
    }

    void loadConfig()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config.watchedDirs = getDefaultMonitorDirs();

        std::string raw;
        if (!readFileUtf8(m_configPath, raw)) {
            return;
        }
        minijson::Value v;
        if (!minijson::parse(raw, v) || !v.isObject()) {
            return;
        }
        m_config.protectionEnabled = v.get("protection_enabled").asBool(true);
        m_config.fsMonitorEnabled = v.get("fs_monitor_enabled").asBool(true);
        m_config.procMonitorEnabled = v.get("proc_monitor_enabled").asBool(true);
        m_config.regMonitorEnabled = v.get("reg_monitor_enabled").asBool(true);
        m_config.selfDefenseEnabled = v.get("self_defense_enabled").asBool(true);
        if (v.get("watched_dirs").isArray()) {
            std::vector<std::wstring> custom;
            for (const auto &d : v.get("watched_dirs").asArray()) {
                std::wstring w = utf8ToWide(d.asString());
                if (!w.empty()) custom.push_back(std::move(w));
            }
            if (!custom.empty()) {
                m_config.watchedDirs = std::move(custom);
            }
        }
    }

    void saveConfigLocked() const
    {
        minijson::Value v = minijson::Value::object();
        v.set("protection_enabled", m_config.protectionEnabled);
        v.set("fs_monitor_enabled", m_config.fsMonitorEnabled);
        v.set("proc_monitor_enabled", m_config.procMonitorEnabled);
        v.set("reg_monitor_enabled", m_config.regMonitorEnabled);
        v.set("self_defense_enabled", m_config.selfDefenseEnabled);
        minijson::Value dirs = minijson::Value::array();
        for (const auto &d : m_config.watchedDirs) {
            dirs.push(wideToUtf8(d));
        }
        v.set("watched_dirs", std::move(dirs));
        writeFileUtf8Atomic(m_configPath, v.dump());
    }

    void applyMonitors()
    {
        bool prot = false, fsOn = false, procOn = false, regOn = false;
        std::vector<std::wstring> dirs;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            prot = m_config.protectionEnabled && m_config.pausedUntilTick == 0;
            fsOn = prot && m_config.fsMonitorEnabled;
            procOn = prot && m_config.procMonitorEnabled;
            regOn = prot && m_config.regMonitorEnabled;
            dirs = m_config.watchedDirs;
        }

        if (fsOn) {
            m_fsMonitor.start(dirs, [this](const std::wstring &p) { onFsFileDetected(p); });
        } else {
            m_fsMonitor.stop();
        }

        if (procOn) {
            m_procMonitor.start([this](uint32_t pid, const std::wstring &p) { onNewProcess(pid, p); });
        } else {
            m_procMonitor.stop();
        }

        if (regOn) {
            m_regMonitor.start([this](const ScanTarget &t) { onRegistryHijackDetected(t); });
        } else {
            m_regMonitor.stop();
        }
    }

    void onRegistryHijackDetected(const ScanTarget &target)
    {
        if (auto hit = m_engines.inspectTarget(target)) {
            recordGuardAlert("registry_monitor", *hit);
            if (hit->ruleId.starts_with("HIJACK.Baseline.") || hit->ruleId.starts_with("BYOVD.")
                    || hit->ruleId.starts_with("HIJACK.Amsi.")
                    || hit->ruleId.starts_with("HIJACK.Desktop.")
                    || hit->ruleId.starts_with("HIJACK.UserChoice.")) {
                TamperEvent ev;
                ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                        + std::to_string(m_tamperSeq.fetch_add(1));
                ev.timestamp = currentTimestamp();
                ev.kind = hit->ruleId.starts_with("HIJACK.Amsi.") ? "amsi_tamper"
                        : hit->ruleId.starts_with("HIJACK.Desktop.") ? "desktop_shell_hijack"
                        : hit->ruleId.starts_with("HIJACK.UserChoice.") ? "default_app_hijack"
                        : "registry_driver_hijack";
                ev.target = hit->displayName;
                ev.details = hit->evidence;
                recordTamperEvent(std::move(ev));
            }
        }
    }

    void onFsFileDetected(const std::wstring &filePath)
    {
        std::filesystem::path p(filePath);
        std::wstring ext = toLowerWide(p.extension().wstring());
        ScanTarget target;
        if (ext == L".sys") {
            target.kind = TargetKind::KernelDriver;
            target.displayName = wideToUtf8(p.filename().wstring());
            target.filePath = filePath;
            target.extraLocation = p.stem().wstring();
            target.extraValueName = L"ImagePath";
            target.serviceType = 1;
        } else if (ext == L".url") {
            UrlShortcutInfo urlInfo = inspectUrlShortcut(filePath);
            if (!urlInfo.valid) {
                return;
            }
            target.kind = TargetKind::DesktopShellHijack;
            target.displayName = wideToUtf8(p.filename().wstring());
            target.filePath = filePath;
            target.commandLine = urlInfo.url;
            target.extraLocation = filePath;
            target.extraValueName = urlInfo.iconFile;
            target.extraMeta = L"desktop_url_shortcut";
        } else {
            target.kind = (ext == L".lnk") ? TargetKind::ShortcutHijack : TargetKind::File;
            target.displayName = wideToUtf8(p.filename().wstring());
            target.filePath = filePath;
            target.extraLocation = filePath;
        }

        if (auto hit = m_engines.inspectTarget(target)) {
            const bool isSysDrop = (ext == L".sys");
            recordGuardAlert(isSysDrop ? "driver_drop_guard" : "fs_monitor", *hit);
            if (isSysDrop) {
                TamperEvent ev;
                ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                        + std::to_string(m_tamperSeq.fetch_add(1));
                ev.timestamp = currentTimestamp();
                ev.kind = "driver_drop_detected";
                ev.target = hit->displayName;
                ev.details = hit->evidence;
                recordTamperEvent(std::move(ev));
            }
        }
    }

    void onNewProcess(uint32_t pid, const std::wstring &imagePath)
    {
        std::filesystem::path p(imagePath);
        ScanTarget target;
        target.kind = TargetKind::Process;
        target.displayName = wideToUtf8(p.filename().wstring());
        target.filePath = imagePath;
        target.pid = pid;

        if (auto hit = m_engines.inspectTarget(target)) {
            if (m_rpc.hasConnectedClients()) {
                ProcMonitor::suspendProcess(pid, true);
            }
            recordGuardAlert("proc_monitor", std::move(*hit));
        }
    }

    void recordGuardAlert(const std::string &source, DetectionHit hit)
    {
        GuardEvent ev;
        ev.id = "ev-" + std::to_string(GetTickCount64()) + "-" + std::to_string(m_eventSeq.fetch_add(1));
        ev.timestamp = currentTimestamp();
        ev.source = source;
        ev.actionTaken = m_rpc.hasConnectedClients() ? "pending" : "logged";
        ev.hit = std::move(hit);

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_events.insert(m_events.begin(), ev);
            if (m_events.size() > 200) {
                m_events.resize(200);
            }
            if (ev.actionTaken == "pending") {
                m_pendingAlerts[ev.id] = ev;
            }
        }

        logWarn("GuardDaemon", "PUP alert [" + source + "]: " + ev.hit.displayName + " - " + ev.hit.evidence);
        m_rpc.broadcastNotification("event.guardAlert", eventToJson(ev));
    }

    bool isReadOnlyRpcMethod(const std::string &method) const
    {
        return method == "status.get"
                || method == "security.getAuthStatus"
                || method == "security.listTamperEvents"
                || method == "guard.listEvents"
                || method == "scan.getResults"
                || method == "quarantine.list"
                || method == "allowlist.list"
                || method == "engines.list"
                || method == "remediation.listRebootLedger"
                || method == "popup.getUserRules"
                || method == "rescue.preflight"
                || method == "rescue.getLastReport";
    }

    bool isPopupScopedRpcMethod(const std::string &method) const
    {
        return method == "popup.getUserRules"
                || method == "popup.saveUserRules"
                || method == "popup.terminateElevatedAd"
                || method == "popup.fixToastVisibility";
    }

    bool requiresChallengeAuth() const
    {
        if (!m_serviceMode) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
    }

    void recordUnauthorizedRpcTamper(const std::string &kind, const std::string &method,
            const RpcCallerIdentity &caller, const std::string &extra = {})
    {
        TamperEvent ev;
        ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                + std::to_string(m_tamperSeq.fetch_add(1));
        ev.timestamp = currentTimestamp();
        ev.kind = kind;
        ev.target = caller.imagePath.empty()
                ? ("PID " + std::to_string(caller.pid))
                : wideToUtf8(caller.imagePath);
        ev.details = "Blocked '" + method + "' from PID " + std::to_string(caller.pid)
                + " (" + ev.target + ")" + (extra.empty() ? "" : (": " + extra));
        recordTamperEvent(std::move(ev));
    }

    bool verifyChallengeTicketOrReject(const minijson::Value &params, const std::string &scope,
            const std::string &method, const RpcCallerIdentity &caller,
            int &errCode, std::string &errMsg)
    {
        if (!requiresChallengeAuth()) {
            return true;
        }
        const std::string ticket = params.get("auth_ticket").asString();
        if (m_tamperAuth.consumeTicket(ticket, scope)) {
            return true;
        }
        errCode = -32010;
        errMsg = "Human verification required (challenge_required:" + scope + ")";
        if (!ticket.empty() || caller.isTrustedGuard) {
            recordUnauthorizedRpcTamper("unauthorized_ticket", method, caller,
                    "Missing or invalid maintenance ticket for scope '" + scope + "'");
        }
        return false;
    }

    minijson::Value handleRpc(const std::string &method, const minijson::Value &params,
            const RpcCallerIdentity &caller, int &errCode, std::string &errMsg)
    {
        // v1.1.5 / v1.1.7.3 Layer 1 Zero-Trust Gate: In service mode, ALL mutating / security RPCs
        // MUST originate from verified ZeroPUP binaries inside InstallDir with sealed SHA-256.
        // ZeroPUPPopupBlocker.exe is granted LEAST-PRIVILEGE access strictly to popup.* RPCs only!
        if (m_serviceMode && !isReadOnlyRpcMethod(method)) {
            const bool trustedFull = caller.isTrustedUi || caller.isTrustedGuard;
            const bool trustedPopupOnly = caller.isTrustedPopupBlocker && isPopupScopedRpcMethod(method);
            if (!trustedFull && !trustedPopupOnly) {
                errCode = -32003;
                errMsg = "Untrusted RPC client rejected by ZeroPUP Self-Defense";
                recordUnauthorizedRpcTamper("untrusted_rpc_client", method, caller,
                        "Caller path/SHA-256 did not match sealed ZeroPUP binaries");
                return minijson::Value::object();
            }
        }

        if (method == "status.get") {
            auto snap = m_rules.snapshot();
            minijson::Value res = minijson::Value::object();
            res.set("version", kAppVersion);
            res.set("service_installed", isServiceInstalled());
            res.set("service_running", isServiceRunning());
            res.set("service_exe_dir", wideToUtf8(m_installDir));
            res.set("elevated", isProcessElevated());
            res.set("data_dir", wideToUtf8(m_dataDir));
            res.set("rules_dir", wideToUtf8(m_rulesDir));
            res.set("rules_updated_at", snap.updatedAt);
            res.set("trusted_signers_count", static_cast<int>(snap.trustedSignersLower.size()));
            res.set("pup_rules_count",
                    static_cast<int>(snap.pupSigners.size() + snap.pupMetadata.size()
                            + snap.persistencePatterns.size() + snap.byovdDrivers.size()
                            + snap.pupDriverSigners.size()));
            res.set("driver_rules_count",
                    static_cast<int>(snap.criticalOsServicesLower.size() + snap.byovdDrivers.size()
                            + snap.pupDriverSigners.size()));
            res.set("pending_reboot_cleanups_count", static_cast<int>(Cleaner::countPendingRebootCleanups()));
            res.set("pending_reboot_ledger_count", static_cast<int>(m_rebootTracker.pendingCount()));
            res.set("ring0_resistance_count", static_cast<int>(m_rebootTracker.ring0ResistanceCount()));
            res.set("last_reboot_reconcile_summary", m_rebootTracker.lastReconcileSummary());
            res.set("in_safe_mode", TamperAuth::isWindowsSafeMode());
            res.set("rescue_armed", m_rescue.isArmed());
            res.set("last_rescue_summary", m_rescue.lastReport().summary);
            res.set("quarantine_count", static_cast<int>(m_quarantine.list().size()));
            res.set("allowlist_count", static_cast<int>(m_allowlist.list().size()));
            res.set("scan_progress", progressToJson(m_scanner.progress()));

            // v1.1.1 Service-only Self-Defense telemetry
            res.set("process_dacl_hardened", SelfDefense::isProcessDaclProtected());
            res.set("scm_recovery_active", m_serviceMode);
            res.set("install_dir_protected", m_installDirProtected.load());
            res.set("data_dir_protected", m_dataDirProtected.load());
            res.set("integrity_sealed_count", static_cast<int>(m_integrity.sealedCount()));
            res.set("tamper_heals_count", static_cast<int>(m_integrity.totalHeals()));

            // v1.1.4 / v1.1.6.1 Windows native kernel/hardware anti-tamper baseline status
            const auto hard = querySystemHardeningStatus();
            res.set("hvci_enabled", hard.hvciEnabled);
            res.set("secure_boot_enabled", hard.secureBootEnabled);
            res.set("ucpd_enabled", hard.ucpdEnabled);
            res.set("credential_guard_enabled", hard.credentialGuardEnabled);
            res.set("lsa_run_as_ppl_enabled", hard.lsaRunAsPplEnabled);

            // v1.1.5 Zero-trust Tamper Auth telemetry
            const auto authSt = m_tamperAuth.status();
            res.set("pin_configured", authSt.pinConfigured);
            res.set("auth_lockout_remaining_sec", authSt.lockoutRemainingSec);
            res.set("ui_hash_compile_time_pinned", m_uiHashCompileTimePinned);

            {
                std::lock_guard<std::mutex> lock(m_mutex);
                int pausedMins = 0;
                if (m_config.pausedUntilTick > GetTickCount64()) {
                    pausedMins = static_cast<int>((m_config.pausedUntilTick - GetTickCount64() + 59999) / 60000);
                }
                res.set("protection_enabled", m_config.protectionEnabled && pausedMins == 0);
                res.set("fs_monitor_enabled", m_config.fsMonitorEnabled);
                res.set("proc_monitor_enabled", m_config.procMonitorEnabled);
                res.set("reg_monitor_enabled", m_config.regMonitorEnabled);
                res.set("self_defense_enabled", m_config.selfDefenseEnabled && !m_maintenanceUnlocked);
                res.set("maintenance_unlocked", m_maintenanceUnlocked);
                res.set("paused_minutes_left", pausedMins);
                res.set("pending_alerts_count", static_cast<int>(m_pendingAlerts.size()));
                res.set("events_count", static_cast<int>(m_events.size()));
                res.set("tamper_events_count", static_cast<int>(m_tamperEvents.size()));

                minijson::Value dirs = minijson::Value::array();
                for (const auto &d : m_config.watchedDirs) {
                    dirs.push(wideToUtf8(d));
                }
                res.set("watched_dirs", std::move(dirs));
            }
            return res;
        }

        if (method == "security.getAuthStatus") {
            const auto st = m_tamperAuth.status();
            int maintSec = 0;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (m_maintenanceUnlocked && m_maintenanceUnlockUntilTick > GetTickCount64()) {
                    maintSec = static_cast<int>(
                            (m_maintenanceUnlockUntilTick - GetTickCount64() + 999) / 1000);
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("pin_configured", st.pinConfigured);
            res.set("lockout_remaining_sec", st.lockoutRemainingSec);
            res.set("maintenance_window_remaining_sec", maintSec);
            return res;
        }

        if (method == "security.requestChallenge") {
            if (m_serviceMode && !caller.isTrustedUi) {
                errCode = -32003;
                errMsg = "Challenge requests are restricted to verified ZeroPUPUI";
                recordUnauthorizedRpcTamper("untrusted_challenge_request", method, caller);
                return minijson::Value::object();
            }
            const std::string action = params.get("action").asString("general");
            auto ch = m_tamperAuth.requestChallenge(action);
            if (ch.blockedByLockout) {
                errCode = -32011;
                errMsg = ch.error;
                return minijson::Value::object();
            }
            if (ch.challengeId.empty()) {
                errCode = -32012;
                errMsg = ch.error.empty() ? "Failed to generate challenge" : ch.error;
                return minijson::Value::object();
            }
            minijson::Value res = minijson::Value::object();
            res.set("challenge_id", ch.challengeId);
            res.set("width", ch.width);
            res.set("height", ch.height);
            res.set("rgba_base64", ch.rgbaBase64);
            res.set("expires_in_sec", ch.expiresInSec);
            res.set("pin_required", ch.pinRequired);
            return res;
        }

        if (method == "security.verifyChallenge") {
            if (m_serviceMode && !caller.isTrustedUi) {
                errCode = -32003;
                errMsg = "Challenge verification is restricted to verified ZeroPUPUI";
                return minijson::Value::object();
            }
            const std::string chId = params.get("challenge_id").asString();
            const std::string code = params.get("code").asString();
            const std::string pin = params.get("pin").asString();
            const std::string action = params.get("action").asString();

            auto vr = m_tamperAuth.verifyChallenge(chId, code, pin, action);
            if (!vr.ok) {
                if (vr.bruteforceTriggered) {
                    recordUnauthorizedRpcTamper("auth_bruteforce", method, caller,
                            "5 consecutive failed verification attempts; 30s lockout activated");
                }
                errCode = vr.lockoutRemainingSec > 0 ? -32011 : -32010;
                errMsg = vr.error;
                return minijson::Value::object();
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("ticket", vr.ticket);
            res.set("expires_in_sec", vr.ticketExpiresInSec);
            return res;
        }

        if (method == "security.setPin") {
            if (m_serviceMode && !caller.isTrustedUi) {
                errCode = -32003;
                errMsg = "PIN management is restricted to verified ZeroPUPUI";
                return minijson::Value::object();
            }
            const std::string chId = params.get("challenge_id").asString();
            const std::string code = params.get("code").asString();
            const std::string currentPin = params.get("current_pin").asString();
            const std::string newPin = params.get("new_pin").asString();

            // Verify 6-digit challenge (+ current PIN if already configured)
            auto vr = m_tamperAuth.verifyChallenge(chId, code, currentPin, "manage_pin");
            if (!vr.ok) {
                if (vr.bruteforceTriggered) {
                    recordUnauthorizedRpcTamper("auth_bruteforce", method, caller,
                            "Repeated failed PIN management attempts; 30s lockout activated");
                }
                errCode = vr.lockoutRemainingSec > 0 ? -32011 : -32010;
                errMsg = vr.error;
                return minijson::Value::object();
            }

            std::string pinErr;
            bool ok = false;
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                if (newPin.empty()) {
                    ok = m_tamperAuth.clearPin(pinErr);
                } else {
                    ok = m_tamperAuth.setPin(newPin, pinErr);
                }
                if (ok) {
                    m_integrity.refreshSeal("tamper_auth.json");
                }
            }
            if (!ok) {
                errCode = -32602;
                errMsg = pinErr;
                return minijson::Value::object();
            }
            logInfo("GuardDaemon", newPin.empty()
                    ? "Maintenance Tamper PIN cleared by verified user"
                    : "Maintenance Tamper PIN updated (PBKDF2-HMAC-SHA256)");
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("pin_configured", m_tamperAuth.hasPin());
            return res;
        }

        if (method == "security.prepareMaintenance") {
            if (!verifyChallengeTicketOrReject(params, "maintenance_unlock", method, caller, errCode, errMsg)) {
                return minijson::Value::object();
            }
            logInfo("GuardDaemon", "Authorized maintenance unlock granted (5-min window)");
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_maintenanceUnlocked = true;
                m_maintenanceUnlockUntilTick = GetTickCount64() + 300000ULL;
            }
            applySelfDefense();
            // Explicitly ensure install & data dirs are unlocked for Inno Setup
            if (isRunningFromProgramFiles()) {
                SelfDefense::setDirectoryHardened(m_installDir, false, true, nullptr);
            }
            SelfDefense::setDirectoryHardened(m_dataDir, false, false, nullptr);
            setServiceSelfDefenseLock(false, nullptr, false);

            // Instruct any open ZeroPUPUI tray instance to release slint_cpp.dll and exit cleanly
            // unless caller explicitly asked to keep UI open (e.g. user clicked Stop Service in UI).
            if (!params.get("keep_ui").asBool(false)) {
                m_rpc.broadcastNotification("event.uiExitForMaintenance", minijson::Value::object());
            }

            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "security.stopService") {
            if (!verifyChallengeTicketOrReject(params, "stop_service", method, caller, errCode, errMsg)) {
                return minijson::Value::object();
            }
            logInfo("GuardDaemon", "Authorized service stop granted by verified user; shutting down cleanly");
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_maintenanceUnlocked = true;
                m_maintenanceUnlockUntilTick = 0;
            }
            applySelfDefense();
            if (isRunningFromProgramFiles()) {
                SelfDefense::setDirectoryHardened(m_installDir, false, true, nullptr);
            }
            SelfDefense::setDirectoryHardened(m_dataDir, false, false, nullptr);
            setServiceSelfDefenseLock(false, nullptr, false);
            m_shutdownRequested.store(true);

            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "security.setSelfDefense") {
            const bool en = params.get("enabled").asBool(true);
            if (!en) {
                if (!verifyChallengeTicketOrReject(params, "disable_self_defense", method, caller, errCode, errMsg)) {
                    return minijson::Value::object();
                }
            }
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_config.selfDefenseEnabled = en;
                    m_maintenanceUnlocked = false;
                    m_maintenanceUnlockUntilTick = 0;
                    saveConfigLocked();
                }
                m_integrity.refreshSeal("guard_config.json");
            }
            applySelfDefense();

            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("self_defense_enabled", en);
            res.set("process_dacl_hardened", SelfDefense::isProcessDaclProtected());
            return res;
        }

        if (method == "security.listTamperEvents") {
            minijson::Value arr = minijson::Value::array();
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto &t : m_tamperEvents) {
                arr.push(tamperEventToJson(t));
            }
            minijson::Value res = minijson::Value::object();
            res.set("events", std::move(arr));
            return res;
        }

        if (method == "guard.setConfig") {
            const bool weakening =
                    (params.contains("protection_enabled") && !params.get("protection_enabled").asBool(true))
                    || (params.contains("fs_monitor_enabled") && !params.get("fs_monitor_enabled").asBool(true))
                    || (params.contains("proc_monitor_enabled") && !params.get("proc_monitor_enabled").asBool(true))
                    || (params.contains("reg_monitor_enabled") && !params.get("reg_monitor_enabled").asBool(true))
                    || (params.contains("pause_minutes") && params.get("pause_minutes").asInt(0) > 0);
            if (weakening) {
                if (!verifyChallengeTicketOrReject(params, "weaken_guard", method, caller, errCode, errMsg)) {
                    return minijson::Value::object();
                }
            }
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    if (params.contains("protection_enabled")) {
                        m_config.protectionEnabled = params.get("protection_enabled").asBool(true);
                        if (m_config.protectionEnabled) {
                            m_config.pausedUntilTick = 0;
                        }
                    }
                    if (params.contains("fs_monitor_enabled")) {
                        m_config.fsMonitorEnabled = params.get("fs_monitor_enabled").asBool(true);
                    }
                    if (params.contains("proc_monitor_enabled")) {
                        m_config.procMonitorEnabled = params.get("proc_monitor_enabled").asBool(true);
                    }
                    if (params.contains("reg_monitor_enabled")) {
                        m_config.regMonitorEnabled = params.get("reg_monitor_enabled").asBool(true);
                    }
                    if (params.contains("pause_minutes")) {
                        int mins = params.get("pause_minutes").asInt(0);
                        if (mins > 0) {
                            m_config.pausedUntilTick = GetTickCount64() + static_cast<uint64_t>(mins) * 60000ULL;
                        } else {
                            m_config.pausedUntilTick = 0;
                        }
                    }
                    if (params.contains("watched_dirs") && params.get("watched_dirs").isArray()) {
                        std::vector<std::wstring> custom;
                        for (const auto &d : params.get("watched_dirs").asArray()) {
                            std::wstring w = normalizePath(utf8ToWide(d.asString()));
                            if (!w.empty()) custom.push_back(std::move(w));
                        }
                        m_config.watchedDirs = std::move(custom);
                    }
                    saveConfigLocked();
                }
                m_integrity.refreshSeal("guard_config.json");
            }
            applyMonitors();
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "guard.listEvents") {
            minijson::Value res = minijson::Value::object();
            minijson::Value arr = minijson::Value::array();
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto &ev : m_events) {
                arr.push(eventToJson(ev));
            }
            res.set("events", std::move(arr));
            return res;
        }

        if (method == "guard.resolveAlert") {
            const std::string alertId = params.get("alert_id").asString();
            const std::string action = params.get("action").asString();
            if (action == "allowlist") {
                if (!verifyChallengeTicketOrReject(params, "allowlist_add", method, caller, errCode, errMsg)) {
                    return minijson::Value::object();
                }
            }
            GuardEvent ev;
            bool found = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto it = m_pendingAlerts.find(alertId);
                if (it != m_pendingAlerts.end()) {
                    ev = it->second;
                    m_pendingAlerts.erase(it);
                    found = true;
                }
            }
            if (!found) {
                errCode = -32004;
                errMsg = "Alert not found or already resolved";
                return minijson::Value::object();
            }

            std::string summary;
            bool rebootReq = false;
            bool ring0Resist = false;
            if (action == "rollback") {
                auto r = m_cleaner.rollbackHijack(ev.hit);
                recordTier2RemediationOutcome(ev.hit, r);
                summary = r.summary;
                rebootReq = r.rebootRequired;
                ring0Resist = r.ring0ResistanceDetected;
                ev.actionTaken = r.success ? "rolled_back" : "failed";
            } else if (action == "quarantine") {
                auto r = m_cleaner.remediate(ev.hit);
                recordTier2RemediationOutcome(ev.hit, r);
                summary = r.summary;
                rebootReq = r.rebootRequired;
                ring0Resist = r.ring0ResistanceDetected;
                ev.actionTaken = r.success ? "quarantined" : "failed";
            } else if (action == "allowlist") {
                if (ev.hit.pid != 0) ProcMonitor::suspendProcess(ev.hit.pid, false);
                if (!ev.hit.sha256.empty()) {
                    std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                    m_allowlist.add("sha256", ev.hit.sha256, "Allowed from Guard alert: " + ev.hit.displayName);
                    m_integrity.sealFile("allowlist.json", m_allowlistPath);
                } else if (!ev.hit.filePath.empty()) {
                    std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                    m_allowlist.add("path", wideToUtf8(ev.hit.filePath), "Allowed from Guard alert");
                    m_integrity.sealFile("allowlist.json", m_allowlistPath);
                }
                ev.actionTaken = "allowlisted";
                summary = "Resumed and added to allowlist";
            } else {
                if (ev.hit.pid != 0) ProcMonitor::suspendProcess(ev.hit.pid, false);
                ev.actionTaken = "allowed_once";
                summary = "Allowed for this occurrence";
            }

            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto &item : m_events) {
                    if (item.id == alertId) {
                        item.actionTaken = ev.actionTaken;
                        break;
                    }
                }
            }

            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("action_taken", ev.actionTaken);
            res.set("reboot_required", rebootReq);
            res.set("ring0_resistance_detected", ring0Resist);
            res.set("summary", summary);
            return res;
        }

        if (method == "scan.start") {
            const std::string mode = params.get("mode").asString("quick_pup");
            auto progressCb = [this](const ScanProgress &p) {
                m_rpc.broadcastNotification("event.scanProgress", progressToJson(p));
            };
            bool started = false;
            if (mode == "custom_path") {
                std::vector<std::wstring> paths;
                for (const auto &v : params.get("paths").asArray()) {
                    std::wstring w = normalizePath(utf8ToWide(v.asString()));
                    if (!w.empty()) paths.push_back(std::move(w));
                }
                if (paths.empty()) {
                    errCode = -32602;
                    errMsg = "No target paths supplied for custom_path scan";
                    return minijson::Value::object();
                }
                started = m_scanner.startCustomPathScan(paths, progressCb);
            } else {
                started = m_scanner.startQuickPupScan(progressCb);
            }
            minijson::Value res = minijson::Value::object();
            res.set("started", started);
            return res;
        }

        if (method == "scan.cancel") {
            m_scanner.cancel();
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "scan.getResults") {
            minijson::Value res = minijson::Value::object();
            res.set("progress", progressToJson(m_scanner.progress()));
            minijson::Value arr = minijson::Value::array();
            for (const auto &h : m_scanner.results()) {
                arr.push(hitToJson(h));
            }
            res.set("hits", std::move(arr));
            return res;
        }

        if (method == "remediate.apply") {
            minijson::Value resultsArr = minijson::Value::array();
            int succeeded = 0;
            bool anyRebootRequired = false;
            bool anyRing0Resistance = false;
            for (const auto &idVal : params.get("hit_ids").asArray()) {
                const std::string hid = idVal.asString();
                if (auto hit = m_scanner.findHitById(hid)) {
                    auto r = m_cleaner.remediate(*hit);
                    recordTier2RemediationOutcome(*hit, r);
                    if (r.success) {
                        ++succeeded;
                        m_scanner.removeHitById(hid);
                    }
                    if (r.rebootRequired) {
                        anyRebootRequired = true;
                    }
                    if (r.ring0ResistanceDetected) {
                        anyRing0Resistance = true;
                    }
                    minijson::Value item = minijson::Value::object();
                    item.set("hit_id", r.hitId);
                    item.set("success", r.success);
                    item.set("reboot_required", r.rebootRequired);
                    item.set("minifilter_unloaded", r.minifilterUnloaded);
                    item.set("ring0_resistance_detected", r.ring0ResistanceDetected);
                    item.set("resistance_reason", r.resistanceReason);
                    item.set("summary", r.summary);
                    item.set("quarantine_id", r.quarantineId);
                    resultsArr.push(std::move(item));
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("succeeded", succeeded);
            res.set("reboot_required", anyRebootRequired);
            res.set("ring0_resistance_detected", anyRing0Resistance);
            res.set("results", std::move(resultsArr));
            return res;
        }

        if (method == "remediation.listRebootLedger") {
            minijson::Value arr = minijson::Value::array();
            for (const auto &e : m_rebootTracker.list()) {
                minijson::Value v = minijson::Value::object();
                v.set("id", e.id);
                v.set("display_name", e.displayName);
                v.set("rule_id", e.ruleId);
                v.set("service_name", wideToUtf8(e.serviceName));
                v.set("file_path", wideToUtf8(e.filePath));
                v.set("queued_at", e.queuedAt);
                v.set("status", e.status);
                v.set("ring0_resistance", e.ring0ResistanceDetected);
                v.set("reconciled_at", e.reconciledAt);
                v.set("details", e.details);
                arr.push(std::move(v));
            }
            minijson::Value res = minijson::Value::object();
            res.set("entries", std::move(arr));
            res.set("last_summary", m_rebootTracker.lastReconcileSummary());
            return res;
        }

        if (method == "quarantine.list") {
            minijson::Value arr = minijson::Value::array();
            for (const auto &q : m_quarantine.list()) {
                minijson::Value v = minijson::Value::object();
                v.set("id", q.id);
                v.set("timestamp", q.timestamp);
                v.set("display_name", q.displayName);
                v.set("rule_id", q.ruleId);
                v.set("reason", q.reason);
                v.set("sha256", q.sha256);
                v.set("original_path", q.originalPathUtf8);
                v.set("target_kind", q.targetKind);
                arr.push(std::move(v));
            }
            minijson::Value res = minijson::Value::object();
            res.set("items", std::move(arr));
            return res;
        }

        if (method == "quarantine.restore") {
            const std::string id = params.get("id").asString();
            const bool alsoAllow = params.get("also_allowlist").asBool(false);
            if (alsoAllow) {
                if (!verifyChallengeTicketOrReject(params, "allowlist_add", method, caller, errCode, errMsg)) {
                    return minijson::Value::object();
                }
            }
            QuarantineEntry restored;
            std::string err;
            if (!m_quarantine.restore(id, err, &restored)) {
                errCode = -32005;
                errMsg = err;
                return minijson::Value::object();
            }
            if (alsoAllow) {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                if (!restored.sha256.empty()) {
                    m_allowlist.add("sha256", restored.sha256, "Restored from Quarantine: " + restored.displayName);
                } else if (!restored.originalPathUtf8.empty()) {
                    m_allowlist.add("path", restored.originalPathUtf8, "Restored from Quarantine");
                }
                m_integrity.sealFile("allowlist.json", m_allowlistPath);
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "quarantine.delete") {
            std::string err;
            if (!m_quarantine.removePermanently(params.get("id").asString(), err)) {
                errCode = -32005;
                errMsg = err;
                return minijson::Value::object();
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "allowlist.list") {
            minijson::Value arr = minijson::Value::array();
            for (const auto &e : m_allowlist.list()) {
                minijson::Value v = minijson::Value::object();
                v.set("id", e.id);
                v.set("type", e.type);
                v.set("value", e.value);
                v.set("note", e.note);
                v.set("created_at", e.createdAt);
                arr.push(std::move(v));
            }
            minijson::Value res = minijson::Value::object();
            res.set("entries", std::move(arr));
            return res;
        }

        if (method == "allowlist.add") {
            if (!verifyChallengeTicketOrReject(params, "allowlist_add", method, caller, errCode, errMsg)) {
                return minijson::Value::object();
            }
            const std::string type = params.get("type").asString("path");
            const std::string val = params.get("value").asString();
            const std::string note = params.get("note").asString();
            const std::string removeHitId = params.get("hit_id").asString();
            if (val.empty()) {
                errCode = -32602;
                errMsg = "Allowlist value cannot be empty";
                return minijson::Value::object();
            }
            AllowlistEntry added;
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                added = m_allowlist.add(type, val, note);
                m_integrity.sealFile("allowlist.json", m_allowlistPath);
            }
            if (!removeHitId.empty()) {
                m_scanner.removeHitById(removeHitId);
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("id", added.id);
            return res;
        }

        if (method == "allowlist.remove") {
            bool removed = false;
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                removed = m_allowlist.remove(params.get("id").asString());
                if (removed) {
                    m_integrity.sealFile("allowlist.json", m_allowlistPath);
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", removed);
            return res;
        }

        if (method == "rules.reload") {
            std::string err;
            if (!m_rules.loadFromDirectory(m_rulesDir, err)) {
                errCode = -32006;
                errMsg = err;
                return minijson::Value::object();
            }
            sealAllProtectedFiles();
            auto snap = m_rules.snapshot();
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("updated_at", snap.updatedAt);
            res.set("pup_rules_count",
                    static_cast<int>(snap.pupSigners.size() + snap.pupMetadata.size()
                            + snap.persistencePatterns.size()));
            return res;
        }

        if (method == "engines.list") {
            minijson::Value arr = minijson::Value::array();
            for (const auto &eng : m_engines.listEngines()) {
                minijson::Value v = minijson::Value::object();
                v.set("id", eng.id);
                v.set("name", eng.name);
                v.set("description", eng.description);
                v.set("enabled", eng.enabled);
                v.set("future_slot", eng.futureSlot);
                arr.push(std::move(v));
            }
            minijson::Value res = minijson::Value::object();
            res.set("engines", std::move(arr));
            return res;
        }

        if (method == "engines.setEnabled") {
            const bool en = params.get("enabled").asBool(true);
            if (!en) {
                if (!verifyChallengeTicketOrReject(params, "weaken_guard", method, caller, errCode, errMsg)) {
                    return minijson::Value::object();
                }
            }
            bool ok = m_engines.setEngineEnabled(params.get("id").asString(), en);
            minijson::Value res = minijson::Value::object();
            res.set("ok", ok);
            return res;
        }

        // v1.1.7.3 Zero-UAC Popup Blocker privileged backend RPCs (least-privilege scoped)
        if (method == "popup.getUserRules") {
            std::string raw;
            readFileUtf8(m_popupUserRulesPath, raw);
            minijson::Value res = minijson::Value::object();
            res.set("json", raw);
            return res;
        }

        if (method == "popup.saveUserRules") {
            const std::string raw = params.get("json").asString();
            minijson::Value parsed;
            if (raw.empty() || raw.size() > 2 * 1024 * 1024
                    || !minijson::parse(raw, parsed) || !parsed.isObject()) {
                errCode = -32602;
                errMsg = "Invalid popup user rules JSON payload";
                return minijson::Value::object();
            }
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                if (!writeFileUtf8Atomic(m_popupUserRulesPath, raw)) {
                    errCode = -32008;
                    errMsg = "Failed to persist popup_user_rules.json";
                    return minijson::Value::object();
                }
                m_integrity.refreshSeal("popup_user_rules.json");
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "popup.terminateElevatedAd") {
            const DWORD targetPid = static_cast<DWORD>(params.get("pid").asInt64(0));
            const std::string ruleId = params.get("rule_id").asString();
            if (targetPid == 0 || targetPid == GetCurrentProcessId() || targetPid == caller.pid) {
                errCode = -32602;
                errMsg = "Invalid target PID";
                return minijson::Value::object();
            }
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    FALSE, targetPid);
            if (!hProc) {
                errCode = -32009;
                errMsg = "Unable to open target process";
                return minijson::Value::object();
            }
            std::wstring imgPath;
            {
                std::wstring buf(1024, L'\0');
                DWORD len = static_cast<DWORD>(buf.size());
                if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len) && len > 0) {
                    buf.resize(len);
                    imgPath = normalizePath(buf);
                }
            }
            const std::wstring lowerPath = toLowerWide(imgPath);
            const std::wstring lowerInstall = toLowerWide(m_installDir);
            std::string procNameLower;
            if (!imgPath.empty()) {
                procNameLower = toLowerAscii(wideToUtf8(std::filesystem::path(imgPath).filename().wstring()));
            }

            // Secondary server-side safety guardrail: never terminate OS / shell / ZeroPUP / main office or browser hosts
            static const std::unordered_set<std::string> kNeverKill = {
                "explorer.exe", "dwm.exe", "csrss.exe", "winlogon.exe", "lsass.exe", "services.exe",
                "svchost.exe", "taskmgr.exe", "conhost.exe", "cmd.exe", "powershell.exe",
                "zeropupguard.exe", "zeropupui.exe", "zeropuppopupblocker.exe",
                "wps.exe", "et.exe", "wpp.exe", "winword.exe", "excel.exe", "powerpnt.exe",
                "chrome.exe", "msedge.exe", "firefox.exe", "wechat.exe", "weixin.exe", "qq.exe"
            };
            const bool blockedTarget = imgPath.empty()
                    || isUnderWindowsSystemDir(imgPath)
                    || (!lowerInstall.empty() && lowerPath.starts_with(lowerInstall))
                    || kNeverKill.count(procNameLower) > 0;
            if (blockedTarget) {
                CloseHandle(hProc);
                errCode = -32003;
                errMsg = "Refused to terminate protected/system/main-host process";
                return minijson::Value::object();
            }

            const BOOL okTerm = TerminateProcess(hProc, 0);
            CloseHandle(hProc);
            if (!okTerm) {
                errCode = -32009;
                errMsg = "TerminateProcess failed";
                return minijson::Value::object();
            }
            logInfo("PopupBackend", "Terminated elevated popup helper PID=" + std::to_string(targetPid)
                    + " (" + procNameLower + ") via rule " + ruleId);
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "popup.fixToastVisibility") {
            const std::string appIdUtf8 = params.get("app_id").asString();
            if (appIdUtf8.empty() || appIdUtf8.size() > 256
                    || appIdUtf8.find('\\') != std::string::npos
                    || appIdUtf8.find('/') != std::string::npos
                    || appIdUtf8.find("..") != std::string::npos) {
                errCode = -32602;
                errMsg = "Invalid AppUserModelId";
                return minijson::Value::object();
            }
            const std::wstring subKey = L"SOFTWARE\\Classes\\AppUserModelId\\" + utf8ToWide(appIdUtf8);
            HKEY hKey = nullptr;
            bool fixed = false;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0,
                        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS
                    && hKey) {
                DWORD type = 0, val = 1, cb = sizeof(DWORD);
                if (RegQueryValueExW(hKey, L"ShowInSettings", nullptr, &type,
                            reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS
                        && type == REG_DWORD && val == 0) {
                    DWORD one = 1;
                    if (RegSetValueExW(hKey, L"ShowInSettings", 0, REG_DWORD,
                                reinterpret_cast<const BYTE *>(&one), sizeof(one)) == ERROR_SUCCESS) {
                        fixed = true;
                        logInfo("PopupBackend", "Restored HKLM ShowInSettings=1 for Toast AppId: " + appIdUtf8);
                    }
                }
                RegCloseKey(hKey);
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("fixed_hklm", fixed);
            return res;
        }

        // v1.1.8 Tier 3 Safe Mode Automated Zero-Lockout Rescue RPCs
        if (method == "rescue.preflight") {
            auto pf = m_rescue.runPreflight(m_rebootTracker, m_rules.snapshot());
            minijson::Value res = minijson::Value::object();
            res.set("is_elevated", pf.isElevated);
            res.set("bcdedit_available", pf.bcdeditAvailable);
            res.set("already_in_safe_mode", pf.alreadyInSafeMode);
            res.set("bitlocker_protected", pf.bitlockerProtected);
            res.set("bitlocker_check_uncertain", pf.bitlockerCheckUncertain);
            res.set("bitlocker_detail", pf.bitlockerStatusDetail);
            res.set("pending_targets_count", static_cast<int>(pf.pendingTargetsCount));
            res.set("can_arm_without_ack", pf.canArmWithoutAck);
            res.set("blocking_reason", pf.blockingReason);
            res.set("rescue_armed", m_rescue.isArmed());
            res.set("last_rescue_summary", m_rescue.lastReport().summary);

            minijson::Value obsArr = minijson::Value::array();
            for (const auto &o : pf.activeRing0Obstacles) obsArr.push(o);
            res.set("active_ring0_obstacles", std::move(obsArr));

            minijson::Value rogueArr = minijson::Value::array();
            for (const auto &r : pf.rogueSafeBootEntries) rogueArr.push(r);
            res.set("rogue_safeboot_entries", std::move(rogueArr));
            return res;
        }

        if (method == "rescue.getLastReport") {
            auto rep = m_rescue.lastReport();
            minijson::Value res = minijson::Value::object();
            res.set("executed_at", rep.executedAt);
            res.set("safe_mode_cleared_first", rep.safeModeClearedFirst);
            res.set("bcd_delete_verified", rep.bcdDeleteVerified);
            res.set("succeeded_count", rep.succeededCount);
            res.set("failed_count", rep.failedCount);
            res.set("summary", rep.summary);
            minijson::Value itemsArr = minijson::Value::array();
            for (const auto &it : rep.items) {
                minijson::Value o = minijson::Value::object();
                o.set("display_name", it.displayName);
                o.set("rule_id", it.ruleId);
                o.set("service_name", wideToUtf8(it.serviceName));
                o.set("file_path", wideToUtf8(it.filePath));
                o.set("success", it.success);
                o.set("quarantine_id", it.quarantineId);
                o.set("detail", it.detail);
                itemsArr.push(std::move(o));
            }
            res.set("items", std::move(itemsArr));
            return res;
        }

        if (method == "rescue.armSafeMode") {
            if (!verifyChallengeTicketOrReject(params, "safe_mode_rescue", method, caller, errCode, errMsg)) {
                return minijson::Value::object();
            }
            const bool ackBitLocker = params.get("acknowledge_bitlocker").asBool(false);
            const bool writeDesk = params.get("write_desktop_report").asBool(true);
            const bool triggerReboot = params.get("trigger_reboot").asBool(true);

            auto targets = SafeModeRescueManager::buildTargetsFromTracker(m_rebootTracker);
            std::string armErr;
            bool ok = false;
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                ok = m_rescue.armRescue(targets, m_rebootTracker, m_rules.snapshot(),
                        ackBitLocker, writeDesk, triggerReboot, armErr);
                if (ok && std::filesystem::exists(m_rescuePlanPath)) {
                    m_integrity.sealFile("rescue_plan.json", m_rescuePlanPath);
                }
            }
            if (!ok) {
                errCode = -32012;
                errMsg = armErr;
                return minijson::Value::object();
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("targets_count", static_cast<int>(targets.size()));
            return res;
        }

        if (method == "rescue.cancelArmed") {
            std::string cErr;
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                m_rescue.cancelArmedRescue(cErr);
                if (std::filesystem::exists(m_rescuePlanPath)) {
                    m_integrity.sealFile("rescue_plan.json", m_rescuePlanPath);
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("warning", cErr);
            return res;
        }

        errCode = -32601;
        errMsg = "Unknown RPC method: " + method;
        return minijson::Value::object();
    }

    bool m_serviceMode = false;
    bool m_maintenanceUnlocked = false;
    bool m_uiHashCompileTimePinned = false;
    uint64_t m_maintenanceUnlockUntilTick = 0;
    std::wstring m_installDir;
    std::wstring m_dataDir;
    std::wstring m_rulesDir;
    std::wstring m_configPath;
    std::wstring m_allowlistPath;
    std::wstring m_tamperAuthPath;
    std::wstring m_rebootLedgerPath;
    std::wstring m_popupUserRulesPath;
    std::wstring m_rescuePlanPath;
    std::wstring m_rescueReportPath;

    RuleStore m_rules;
    Allowlist m_allowlist;
    QuarantineVault m_quarantine;
    EngineRegistry m_engines;
    ScanManager m_scanner;
    Cleaner m_cleaner;
    PendingRebootTracker m_rebootTracker;
    SafeModeRescueManager m_rescue;
    IntegrityGuard m_integrity;
    TamperAuth m_tamperAuth;
    FsMonitor m_fsMonitor;
    ProcMonitor m_procMonitor;
    RegistryMonitor m_regMonitor;
    RpcServer m_rpc;

    mutable std::mutex m_mutex;
    std::mutex m_integrityOpMutex;
    GuardConfig m_config;
    std::vector<GuardEvent> m_events;
    std::vector<TamperEvent> m_tamperEvents;
    std::unordered_map<std::string, GuardEvent> m_pendingAlerts;
    std::atomic<uint64_t> m_eventSeq { 1 };
    std::atomic<uint64_t> m_tamperSeq { 1 };
    std::atomic<bool> m_shutdownRequested { false };
    std::atomic<bool> m_installDirProtected { false };
    std::atomic<bool> m_dataDirProtected { false };
    std::atomic<bool> m_suspendRunning { false };
    std::thread m_suspendThread;
};

void requestTrayUiGracefulExit()
{
    HWND hTray = FindWindowW(L"ZeroPUPTrayHostWindow", nullptr);
    if (!hTray) return;
    PostMessageW(hTray, WM_CLOSE, 0, 0);
    for (int i = 0; i < 20; ++i) {
        Sleep(100);
        if (!FindWindowW(L"ZeroPUPTrayHostWindow", nullptr)) {
            break;
        }
    }
}

bool callGuardPipeOnce(const std::string &method, const minijson::Value &params,
        minijson::Value &outResult, std::string &outError)
{
    HANDLE hPipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) {
        outError = "ZeroPUPGuardSvc pipe unavailable";
        return false;
    }
    auto req = makeRpcRequest(1, method, params);
    bool ok = false;
    if (writePipeFrameOverlapped(hPipe, req.dump(), 3000)) {
        std::string reply;
        if (readPipeFrameOverlapped(hPipe, reply, 3000)) {
            minijson::Value rv;
            if (minijson::parse(reply, rv) && rv.isObject()) {
                if (rv.contains("error")) {
                    outError = rv.get("error").get("message").asString("RPC rejected");
                } else {
                    outResult = rv.get("result");
                    ok = true;
                }
            } else {
                outError = "Malformed RPC reply";
            }
        } else {
            outError = "Timed out reading RPC reply";
        }
    } else {
        outError = "Timed out writing RPC request";
    }
    CloseHandle(hPipe);
    return ok;
}

// Exit code 0 = Self-Defense is ACTIVE and locked (requires human verification).
// Exit code 2 = Service stopped, Self-Defense OFF, or already unlocked for maintenance.
int runCheckSelfDefense()
{
    if (!isServiceRunning()) {
        return 2;
    }
    minijson::Value res;
    std::string err;
    if (!callGuardPipeOnce("status.get", minijson::Value::object(), res, err)) {
        return 2;
    }
    const bool active = res.get("self_defense_enabled").asBool(false)
            && !res.get("maintenance_unlocked").asBool(false);
    return active ? 0 : 2;
}

int runPrepareMaintenance(bool closeUi = true, const std::string &ticket = {})
{
    if (isServiceRunning()) {
        minijson::Value params = minijson::Value::object();
        if (!closeUi) {
            params.set("keep_ui", true);
        }
        if (!ticket.empty()) {
            params.set("auth_ticket", ticket);
        }
        minijson::Value res;
        std::string err;
        if (!callGuardPipeOnce("security.prepareMaintenance", params, res, err)) {
            std::cerr << "Maintenance unlock rejected: " << err << "\n";
            return 1;
        }
        Sleep(250);
    }

    if (closeUi) {
        requestTrayUiGracefulExit();
    }
    return 0;
}

int runDisableSelfDefense(const std::string &ticket)
{
    minijson::Value params = minijson::Value::object();
    params.set("enabled", false);
    if (!ticket.empty()) {
        params.set("auth_ticket", ticket);
    }
    minijson::Value res;
    std::string err;
    if (!callGuardPipeOnce("security.setSelfDefense", params, res, err)) {
        std::cerr << "Disable Self-Defense rejected: " << err << "\n";
        return 1;
    }
    return res.get("ok").asBool(false) ? 0 : 1;
}

int runSafeModeReset()
{
    if (!TamperAuth::isWindowsSafeMode()) {
        std::cerr << "Refused: --safe-mode-reset is ONLY permitted when Windows is booted in Safe Mode (SM_CLEANBOOT != 0).\n";
        return 1;
    }
    if (!isProcessElevated()) {
        std::cerr << "Administrator privileges required for Safe Mode emergency reset.\n";
        return 1;
    }

    std::string err;
    setServiceSelfDefenseLock(false, &err, /*allowEmergencyTakeOwnership=*/true);
    if (isRunningFromProgramFiles()) {
        SelfDefense::setDirectoryHardened(getExecutableDir(), false, true, nullptr);
    }
    const std::wstring dataDir = getDataDir();
    SelfDefense::setDirectoryHardened(dataDir, false, false, nullptr);

    // Clear Tamper PIN
    const std::wstring authPath = (std::filesystem::path(dataDir) / L"tamper_auth.json").wstring();
    writeFileUtf8Atomic(authPath, "{\n  \"version\": 1,\n  \"enabled\": false\n}\n");

    // Disable Self-Defense in guard_config.json so normal boot starts unlocked for recovery
    const std::wstring cfgPath = (std::filesystem::path(dataDir) / L"guard_config.json").wstring();
    std::string cfgText;
    minijson::Value cfg = minijson::Value::object();
    if (readFileUtf8(cfgPath, cfgText)) {
        minijson::Value parsed;
        if (minijson::parse(cfgText, parsed) && parsed.isObject()) {
            cfg = std::move(parsed);
        }
    }
    cfg.set("self_defense_enabled", false);
    writeFileUtf8Atomic(cfgPath, cfg.dump());

    std::cout << "ZeroPUP Safe Mode emergency reset completed:\n"
              << "  - Tamper PIN cleared\n"
              << "  - Self-Defense set to OFF\n"
              << "  - Service DACL and directory NTFS ACLs unlocked\n";
    return 0;
}

std::string queryOsVersionString()
{
    using RtlGetNtVersionNumbersFn = void(WINAPI *)(LPDWORD, LPDWORD, LPDWORD);
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        auto fn = reinterpret_cast<RtlGetNtVersionNumbersFn>(
                GetProcAddress(hNt, "RtlGetNtVersionNumbers"));
        if (fn) {
            DWORD major = 0, minor = 0, build = 0;
            fn(&major, &minor, &build);
            build &= 0x0FFFFFFF;
            std::string label;
            if (major == 6 && minor == 1) label = "Windows 7 / Server 2008 R2";
            else if (major == 6 && minor == 2) label = "Windows 8 / Server 2012";
            else if (major == 6 && minor == 3) label = "Windows 8.1 / Server 2012 R2";
            else if (major == 10 && build >= 22000) label = "Windows 11";
            else if (major == 10) label = "Windows 10";
            else label = "Windows";
            return label + " (" + std::to_string(major) + "." + std::to_string(minor)
                    + ", Build " + std::to_string(build) + ")";
        }
    }
    return "Windows (unknown build)";
}

int runStatusCli()
{
    const bool svcInstalled = isServiceInstalled();
    const bool svcRunning = isServiceRunning();
    std::cout << "==========================================================\n"
              << "  ZeroPUP Guard CLI v" << kAppVersion << "\n"
              << "==========================================================\n"
              << "  OS Version        : " << queryOsVersionString() << "\n"
              << "  Elevated (Admin)  : " << (isProcessElevated() ? "Yes" : "No") << "\n"
              << "  Windows Safe Mode : " << (TamperAuth::isWindowsSafeMode() ? "Yes" : "No") << "\n"
              << "  Service Installed : " << (svcInstalled ? "Yes (ZeroPUPGuardSvc)" : "No") << "\n"
              << "  Service Running   : " << (svcRunning ? "Yes" : "No") << "\n";

    minijson::Value st;
    std::string err;
    if (svcRunning && callGuardPipeOnce("status.get", minijson::Value::object(), st, err)) {
        std::cout << "  Real-Time Guard   : "
                  << (st.get("protection_enabled").asBool(false) ? "ACTIVE" : "PAUSED/OFF") << "\n"
                  << "  Self-Defense      : "
                  << (st.get("self_defense_enabled").asBool(false) ? "LOCKED" : "OFF/UNLOCKED") << "\n"
                  << "  Tamper PIN        : "
                  << (st.get("pin_configured").asBool(false) ? "Configured" : "Not set (anti-OCR captcha only)") << "\n"
                  << "  PUP Rules Loaded  : " << st.get("pup_rules_count").asInt(0)
                  << " (Updated: " << st.get("rules_updated_at").asString("unknown") << ")\n"
                  << "  Quarantine Items  : " << st.get("quarantine_count").asInt(0) << "\n"
                  << "  Pending Reboots   : " << st.get("pending_reboot_ledger_count").asInt(0) << "\n"
                  << "  Data Directory    : " << st.get("data_dir").asString() << "\n"
                  << "  Rules Directory   : " << st.get("rules_dir").asString() << "\n";
    } else {
        RuleStore rules;
        std::string rerr;
        rules.loadFromDirectory(getRulesDir(), rerr);
        auto snap = rules.snapshot();
        const int ruleCount = static_cast<int>(snap.pupSigners.size() + snap.pupMetadata.size()
                + snap.persistencePatterns.size() + snap.byovdDrivers.size()
                + snap.pupDriverSigners.size());
        QuarantineVault qv;
        qv.init((std::filesystem::path(getDataDir()) / L"Quarantine").wstring());
        std::cout << "  Mode              : Standalone / Offline (service not running)\n"
                  << "  PUP Rules Loaded  : " << ruleCount
                  << " (Updated: " << (snap.updatedAt.empty() ? "unknown" : snap.updatedAt) << ")\n"
                  << "  Quarantine Items  : " << qv.list().size() << "\n"
                  << "  Data Directory    : " << wideToUtf8(getDataDir()) << "\n"
                  << "  Rules Directory   : " << wideToUtf8(getRulesDir()) << "\n";
    }
    std::cout << "==========================================================\n";
    return 0;
}

int runQuarantineListCli()
{
    minijson::Value res;
    std::string err;
    if (isServiceRunning() && callGuardPipeOnce("quarantine.list", minijson::Value::object(), res, err)) {
        const auto &items = res.get("items").asArray();
        std::cout << "Quarantine Vault (" << items.size() << " item(s)) [via ZeroPUPGuardSvc]:\n";
        for (size_t i = 0; i < items.size(); ++i) {
            const auto &it = items[i];
            std::cout << "  [" << (i + 1) << "] ID=" << it.get("id").asString()
                      << " | " << it.get("display_name").asString()
                      << " | " << it.get("rule_id").asString()
                      << " | " << it.get("timestamp").asString()
                      << "\n      Original: " << it.get("original_path").asString() << "\n";
        }
        return 0;
    }

    QuarantineVault qv;
    qv.init((std::filesystem::path(getDataDir()) / L"Quarantine").wstring());
    const auto items = qv.list();
    std::cout << "Quarantine Vault (" << items.size() << " item(s)):\n";
    for (size_t i = 0; i < items.size(); ++i) {
        const auto &q = items[i];
        std::cout << "  [" << (i + 1) << "] ID=" << q.id
                  << " | " << q.displayName
                  << " | " << q.ruleId
                  << " | " << q.timestamp
                  << "\n      Original: " << q.originalPathUtf8 << "\n";
    }
    return 0;
}

int runQuarantineRestoreCli(const std::string &id)
{
    if (id.empty()) {
        std::cerr << "Error: --quarantine-restore requires a Quarantine ID.\n";
        return 1;
    }
    if (isServiceRunning()) {
        minijson::Value params = minijson::Value::object();
        params.set("id", id);
        params.set("also_allowlist", false);
        minijson::Value res;
        std::string err;
        if (callGuardPipeOnce("quarantine.restore", params, res, err)) {
            std::cout << "Restored quarantine item '" << id << "' successfully [via ZeroPUPGuardSvc].\n";
            return 0;
        }
        std::cerr << "Quarantine restore via service failed: " << err << "\n";
        return 1;
    }

    QuarantineVault qv;
    qv.init((std::filesystem::path(getDataDir()) / L"Quarantine").wstring());
    std::string err;
    QuarantineEntry restored;
    if (!qv.restore(id, err, &restored)) {
        std::cerr << "Quarantine restore failed: " << err << "\n";
        return 1;
    }
    std::cout << "Restored '" << restored.displayName << "' -> " << restored.originalPathUtf8 << "\n";
    return 0;
}

int runCliScan(const std::vector<std::wstring> &customPaths, bool cleanMode, bool autoYes)
{
    const bool isCustom = !customPaths.empty();

    // When cleaning while ZeroPUPGuardSvc is running, execute via authenticated RPC so LocalSystem
    // can write to hardened Quarantine / HKLM / Services without NTFS Self-Defense ACL conflicts.
    if (cleanMode && isServiceRunning()) {
        minijson::Value startParams = minijson::Value::object();
        startParams.set("mode", isCustom ? "custom_path" : "quick_pup");
        if (isCustom) {
            minijson::Value arr = minijson::Value::array();
            for (const auto &p : customPaths) {
                arr.push(wideToUtf8(p));
            }
            startParams.set("paths", std::move(arr));
        }
        minijson::Value startRes;
        std::string err;
        if (callGuardPipeOnce("scan.start", startParams, startRes, err)) {
            minijson::Value res;
            for (;;) {
                Sleep(150);
                if (!callGuardPipeOnce("scan.getResults", minijson::Value::object(), res, err)) {
                    std::cerr << "Failed to query scan progress from service: " << err << "\n";
                    return 1;
                }
                if (!res.get("progress").get("running").asBool(false)) {
                    break;
                }
            }
            const auto &prog = res.get("progress");
            const auto &hits = res.get("hits").asArray();
            std::cout << "ZeroPUP " << (isCustom ? "Custom Path" : "Quick PUP")
                      << " Scan complete [via service]: scanned="
                      << prog.get("scanned_items").asInt(0)
                      << " detections=" << hits.size() << "\n";
            minijson::Value hitIds = minijson::Value::array();
            for (size_t i = 0; i < hits.size(); ++i) {
                const auto &h = hits[i];
                std::cout << "  [" << (i + 1) << "] [" << h.get("target_kind").asString() << "] "
                          << h.get("display_name").asString()
                          << " | " << h.get("rule_id").asString()
                          << " | " << h.get("evidence").asString() << "\n";
                hitIds.push(h.get("id").asString());
            }
            if (hits.empty()) {
                return 0;
            }
            if (!autoYes) {
                std::cout << "\nConfirm remediation of " << hits.size()
                          << " detection(s)? (Files are safely backed up to Quarantine) [y/N]: ";
                std::string ans;
                std::getline(std::cin, ans);
                if (ans.empty() || (ans[0] != 'y' && ans[0] != 'Y')) {
                    std::cout << "Remediation cancelled by user.\n";
                    return 0;
                }
            }
            minijson::Value remParams = minijson::Value::object();
            remParams.set("hit_ids", std::move(hitIds));
            minijson::Value remRes;
            if (!callGuardPipeOnce("remediate.apply", remParams, remRes, err)) {
                std::cerr << "Remediation RPC failed: " << err << "\n";
                return 1;
            }
            for (const auto &item : remRes.get("results").asArray()) {
                const bool ok = item.get("success").asBool(false);
                std::cout << (ok ? "  [OK] " : "  [FAIL] ") << item.get("summary").asString();
                const std::string qid = item.get("quarantine_id").asString();
                if (!qid.empty()) std::cout << " (Quarantine ID: " << qid << ")";
                if (item.get("reboot_required").asBool(false)) std::cout << " [REBOOT REQUIRED]";
                std::cout << "\n";
            }
            std::cout << "Remediation finished: succeeded=" << remRes.get("succeeded").asInt(0)
                      << "/" << hits.size() << "\n";
            return 0;
        }
        std::cerr << "Unable to delegate cleanup to running ZeroPUPGuardSvc (" << err << ").\n"
                  << "Please run ZeroPUPGuard.exe from the installed service directory as Administrator.\n";
        return 1;
    }

    // Standalone / offline mode (also used for fast read-only --scan-cli / --scan-path)
    RuleStore rules;
    std::string err;
    rules.loadFromDirectory(getRulesDir(), err);
    Allowlist allow;
    allow.load((std::filesystem::path(getDataDir()) / L"allowlist.json").wstring());
    EngineRegistry engines(rules, allow);
    ScanManager scanner(engines);

    std::atomic<bool> done { false };
    auto progressCb = [&](const ScanProgress &p) {
        if (!p.running) done.store(true);
    };
    const bool started = isCustom
            ? scanner.startCustomPathScan(customPaths, progressCb)
            : scanner.startQuickPupScan(progressCb);
    if (!started) {
        std::cerr << "Failed to start scan.\n";
        return 1;
    }
    while (!done.load()) {
        Sleep(50);
    }
    auto p = scanner.progress();
    auto hits = scanner.results();
    std::cout << "ZeroPUP " << (isCustom ? "Custom Path" : "Quick PUP")
              << " Scan complete: scanned=" << p.scannedItems
              << " detections=" << hits.size() << "\n";
    for (size_t i = 0; i < hits.size(); ++i) {
        const auto &h = hits[i];
        std::cout << "  [" << (i + 1) << "] [" << targetKindToString(h.targetKind) << "] "
                  << h.displayName << " | " << h.ruleId << " | " << h.evidence << "\n";
    }

    if (!cleanMode || hits.empty()) {
        return 0;
    }

    if (!isProcessElevated()) {
        std::cerr << "Warning: Running without Administrator privileges; system services/drivers/HKLM cleanup may fail.\n";
    }
    if (!autoYes) {
        std::cout << "\nConfirm remediation of " << hits.size()
                  << " detection(s)? (Files are safely backed up to Quarantine) [y/N]: ";
        std::string ans;
        std::getline(std::cin, ans);
        if (ans.empty() || (ans[0] != 'y' && ans[0] != 'Y')) {
            std::cout << "Remediation cancelled by user.\n";
            return 0;
        }
    }

    QuarantineVault qv;
    qv.init((std::filesystem::path(getDataDir()) / L"Quarantine").wstring());
    Cleaner cleaner(qv);
    int succeeded = 0;
    bool anyReboot = false;
    for (const auto &h : hits) {
        auto r = cleaner.remediate(h);
        if (r.success) ++succeeded;
        if (r.rebootRequired) anyReboot = true;
        std::cout << (r.success ? "  [OK] " : "  [FAIL] ") << r.summary;
        if (!r.quarantineId.empty()) std::cout << " (Quarantine ID: " << r.quarantineId << ")";
        if (r.rebootRequired) std::cout << " [REBOOT REQUIRED]";
        std::cout << "\n";
    }
    std::cout << "Remediation finished: succeeded=" << succeeded << "/" << hits.size() << "\n";
    if (anyReboot) {
        std::cout << "One or more stubborn items were scheduled for boot-time removal. Please restart Windows.\n";
    }
    return 0;
}

int runInteractiveStopService()
{
    if (!isServiceRunning()) {
        std::cout << "ZeroPUPGuardSvc is already stopped.\n";
        return 0;
    }

    if (runCheckSelfDefense() == 0) {
        std::string ticket, authErr;
        if (!runWin32ChallengeDialog(
                "stop_service",
                L"ZeroPUP 安全验证 — 停止后台守护服务",
                L"正在请求停止 ZeroPUPGuardSvc 后台实时守护服务。\n"
                L"为防止流氓软件静默关闭保护，请输入下方 6 位动态验证码以确认本人操作：",
                callGuardPipeOnce, ticket, authErr)) {
            std::cerr << "Interactive verification aborted: " << authErr << "\n";
            return 1;
        }
        minijson::Value params = minijson::Value::object();
        params.set("auth_ticket", ticket);
        minijson::Value res;
        std::string rpcErr;
        if (!callGuardPipeOnce("security.stopService", params, res, rpcErr)) {
            std::cerr << "Service stop rejected: " << rpcErr << "\n";
            return 1;
        }
        for (int i = 0; i < 40; ++i) {
            Sleep(150);
            if (!isServiceRunning()) break;
        }
        if (isServiceRunning()) {
            std::string stopErr;
            stopWindowsService(stopErr);
        }
    } else {
        std::string stopErr;
        if (!stopWindowsService(stopErr)) {
            std::cerr << "Stop service failed: " << stopErr << "\n";
            return 1;
        }
    }

    if (isRunningFromProgramFiles()) {
        SelfDefense::setDirectoryHardened(getExecutableDir(), false, true, nullptr);
    }
    SelfDefense::setDirectoryHardened(getDataDir(), false, false, nullptr);
    std::cout << "ZeroPUPGuardSvc stopped cleanly.\n";
    return 0;
}

int runInteractiveUninstallService()
{
    if (isServiceRunning() && runCheckSelfDefense() == 0) {
        std::string ticket, authErr;
        if (!runWin32ChallengeDialog(
                "maintenance_unlock",
                L"ZeroPUP 安全验证 — 卸载后台守护服务",
                L"正在请求卸载 ZeroPUPGuardSvc 服务并解除自保护目录锁。\n"
                L"为防止流氓软件静默卸载保护，请输入下方 6 位动态验证码以确认本人操作：",
                callGuardPipeOnce, ticket, authErr)) {
            std::cerr << "Interactive verification aborted: " << authErr << "\n";
            return 1;
        }
        if (runPrepareMaintenance(true, ticket) != 0) {
            std::cerr << "Maintenance unlock failed.\n";
            return 1;
        }
    } else if (isServiceRunning()) {
        runPrepareMaintenance(true, {});
    }

    std::string err;
    if (!uninstallWindowsService(err)) {
        std::cerr << "Uninstall service failed: " << err << "\n";
        return 1;
    }
    if (isRunningFromProgramFiles()) {
        SelfDefense::setDirectoryHardened(getExecutableDir(), false, true, nullptr);
    }
    SelfDefense::setDirectoryHardened(getDataDir(), false, false, nullptr);
    std::cout << "ZeroPUPGuardSvc uninstalled and directory locks released.\n";
    return 0;
}

int runRescuePreflightCli()
{
    minijson::Value res;
    std::string err;
    if (isServiceRunning() && callGuardPipeOnce("rescue.preflight", minijson::Value::object(), res, err)) {
        std::cout << "==========================================================\n"
                  << "  ZeroPUP Tier 3 Safe Mode Preflight [via ZeroPUPGuardSvc]\n"
                  << "==========================================================\n"
                  << "  Already in Safe Mode : " << (res.get("already_in_safe_mode").asBool(false) ? "Yes" : "No") << "\n"
                  << "  bcdedit.exe Ready    : " << (res.get("bcdedit_available").asBool(false) ? "Yes" : "No") << "\n"
                  << "  BitLocker Protected  : " << (res.get("bitlocker_protected").asBool(false) ? "YES (BLOCKED unless acknowledged!)" : "No") << "\n"
                  << "  BitLocker Detail     : " << res.get("bitlocker_detail").asString() << "\n"
                  << "  Stubborn Targets     : " << res.get("pending_targets_count").asInt(0) << "\n"
                  << "  Rescue Armed         : " << (res.get("rescue_armed").asBool(false) ? "YES" : "No") << "\n";
        const auto &obs = res.get("active_ring0_obstacles").asArray();
        if (!obs.empty()) {
            std::cout << "  Active Ring-0 Obstacles:\n";
            for (const auto &o : obs) std::cout << "    - " << o.asString() << "\n";
        }
        const auto &rog = res.get("rogue_safeboot_entries").asArray();
        if (!rog.empty()) {
            std::cout << "  Rogue SafeBoot\\Minimal Entries:\n";
            for (const auto &r : rog) std::cout << "    - " << r.asString() << "\n";
        }
        if (!res.get("blocking_reason").asString().empty()) {
            std::cout << "  Preflight Notice     : " << res.get("blocking_reason").asString() << "\n";
        }
        if (!res.get("last_rescue_summary").asString().empty()) {
            std::cout << "  Last Rescue Report   : " << res.get("last_rescue_summary").asString() << "\n";
        }
        std::cout << "==========================================================\n";
        return 0;
    }

    // Standalone local preflight fallback (read-only)
    RuleStore rules;
    std::string rerr;
    rules.loadFromDirectory(getRulesDir(), rerr);
    PendingRebootTracker tracker;
    tracker.load((std::filesystem::path(getDataDir()) / L"pending_reboots.json").wstring());
    SafeModeRescueManager mgr;
    mgr.init((std::filesystem::path(getDataDir()) / L"rescue_plan.json").wstring(),
             (std::filesystem::path(getDataDir()) / L"last_rescue_report.json").wstring());
    auto pf = mgr.runPreflight(tracker, rules.snapshot());
    std::cout << "==========================================================\n"
              << "  ZeroPUP Tier 3 Safe Mode Preflight [Local Read-Only]\n"
              << "==========================================================\n"
              << "  Elevated (Admin)     : " << (pf.isElevated ? "Yes" : "No") << "\n"
              << "  Already in Safe Mode : " << (pf.alreadyInSafeMode ? "Yes" : "No") << "\n"
              << "  bcdedit.exe Ready    : " << (pf.bcdeditAvailable ? "Yes" : "No") << "\n"
              << "  BitLocker Protected  : " << (pf.bitlockerProtected ? "YES (BLOCKED unless acknowledged!)" : "No") << "\n"
              << "  BitLocker Detail     : " << pf.bitlockerStatusDetail << "\n"
              << "  Stubborn Targets     : " << pf.pendingTargetsCount << "\n"
              << "  Active Ring-0 Count  : " << pf.activeRing0Obstacles.size() << "\n"
              << "  Rogue SafeBoot Count : " << pf.rogueSafeBootEntries.size() << "\n";
    if (!pf.blockingReason.empty()) {
        std::cout << "  Preflight Notice     : " << pf.blockingReason << "\n";
    }
    std::cout << "==========================================================\n";
    return 0;
}

int runInteractiveArmRescue(bool ackBitLocker, bool triggerReboot)
{
    if (!isServiceRunning()) {
        std::cerr << "ZeroPUPGuardSvc must be running to arm Tier 3 Safe Mode Rescue.\n";
        return 1;
    }

    minijson::Value pf;
    std::string err;
    if (!callGuardPipeOnce("rescue.preflight", minijson::Value::object(), pf, err)) {
        std::cerr << "Preflight failed: " << err << "\n";
        return 1;
    }
    if (pf.get("pending_targets_count").asInt(0) == 0) {
        std::cout << "No pending or survived-reboot stubborn PUP targets found. Nothing to arm.\n";
        return 0;
    }
    if (pf.get("bitlocker_protected").asBool(false) && !ackBitLocker) {
        std::cerr << "BLOCKED: BitLocker is ON on the system drive!\n"
                  << "Entering Safe Mode may prompt for your 48-digit BitLocker recovery key.\n"
                  << "Suspend BitLocker first or confirm backup and re-run with --ack-bitlocker.\n";
        return 2;
    }

    std::string ticket, authErr;
    if (!runWin32ChallengeDialog(
            "safe_mode_rescue",
            L"ZeroPUP Tier 3 — 安全模式一键清除安全验证",
            L"即将配置一次性的最小安全模式引导以彻底清除顽固内核流氓驱动。\n"
            L"进入安全模式后第一步将自动删除 safeboot 引导标志（零锁死保证），清除完毕后自动重启回正常桌面。\n"
            L"请输入下方 6 位动态验证码以授权本次操作：",
            callGuardPipeOnce, ticket, authErr)) {
        std::cerr << "Verification aborted: " << authErr << "\n";
        return 1;
    }

    minijson::Value params = minijson::Value::object();
    params.set("auth_ticket", ticket);
    params.set("acknowledge_bitlocker", ackBitLocker);
    params.set("write_desktop_report", true);
    params.set("trigger_reboot", triggerReboot);
    minijson::Value res;
    if (!callGuardPipeOnce("rescue.armSafeMode", params, res, err)) {
        std::cerr << "Failed to arm Safe Mode rescue: " << err << "\n";
        return 1;
    }
    std::cout << "Tier 3 Safe Mode Rescue ARMED cleanly for "
              << res.get("targets_count").asInt(0) << " stubborn target(s).\n";
    return 0;
}

int runRescueCancelCli()
{
    if (isServiceRunning()) {
        minijson::Value res;
        std::string err;
        if (callGuardPipeOnce("rescue.cancelArmed", minijson::Value::object(), res, err)) {
            std::cout << "Cancelled armed Tier 3 Safe Mode rescue cleanly.\n";
            return 0;
        }
        std::cerr << "Cancel rescue failed: " << err << "\n";
        return 1;
    }
    SafeModeRescueManager mgr;
    mgr.init((std::filesystem::path(getDataDir()) / L"rescue_plan.json").wstring(),
             (std::filesystem::path(getDataDir()) / L"last_rescue_report.json").wstring());
    std::string err;
    mgr.cancelArmedRescue(err);
    std::cout << "Cleared local Safe Mode rescue state.\n";
    return 0;
}

std::atomic<bool> g_debugStop { false };
BOOL WINAPI consoleCtrlHandler(DWORD ctrlType)
{
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_BREAK_EVENT) {
        g_debugStop.store(true);
        return TRUE;
    }
    return FALSE;
}

} // namespace
} // namespace zeropup

int wmain(int argc, wchar_t *argv[])
{
    zeropup::applyProcessHardening();
    zeropup::SelfDefense::applyDaemonExtraMitigations();
    zeropup::enableDebugPrivilege();

    bool serviceMode = false;
    bool debugForeground = false;
    bool cliScan = false;
    bool cliScanClean = false;
    bool cliAutoYes = false;
    bool cliStatus = false;
    bool cliQuarantineList = false;
    bool cliQuarantineRestore = false;
    bool installSvc = false;
    bool uninstallSvc = false;
    bool interactiveUninstallSvc = false;
    bool startSvc = false;
    bool stopSvc = false;
    bool interactiveStopSvc = false;
    bool prepareMaint = false;
    bool disableSelfDef = false;
    bool checkSelfDef = false;
    bool safeModeReset = false;
    bool cliRescuePreflight = false;
    bool cliInteractiveArmRescue = false;
    bool cliRescueCancel = false;
    bool cliAckBitLocker = false;
    bool cliNoReboot = false;
    std::string cliTicket;
    std::string cliRestoreId;
    std::vector<std::wstring> cliScanPaths;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg(argv[i]);
        if (arg == L"--service") serviceMode = true;
        else if (arg == L"--debug-foreground") debugForeground = true;
        else if (arg == L"--scan-cli") cliScan = true;
        else if (arg == L"--scan-clean") { cliScan = true; cliScanClean = true; }
        else if (arg == L"--clean") cliScanClean = true;
        else if (arg == L"--yes" || arg == L"-y") cliAutoYes = true;
        else if (arg == L"--scan-path" && i + 1 < argc) {
            cliScan = true;
            cliScanPaths.push_back(zeropup::normalizePath(argv[++i]));
        }
        else if (arg == L"--status-cli") cliStatus = true;
        else if (arg == L"--quarantine-list") cliQuarantineList = true;
        else if (arg == L"--quarantine-restore" && i + 1 < argc) {
            cliQuarantineRestore = true;
            cliRestoreId = zeropup::wideToUtf8(argv[++i]);
        }
        else if (arg == L"--install-service") installSvc = true;
        else if (arg == L"--uninstall-service") uninstallSvc = true;
        else if (arg == L"--interactive-uninstall-service") interactiveUninstallSvc = true;
        else if (arg == L"--start-service") startSvc = true;
        else if (arg == L"--stop-service") stopSvc = true;
        else if (arg == L"--interactive-stop-service") interactiveStopSvc = true;
        else if (arg == L"--prepare-maintenance") prepareMaint = true;
        else if (arg == L"--disable-self-defense") disableSelfDef = true;
        else if (arg == L"--check-self-defense") checkSelfDef = true;
        else if (arg == L"--safe-mode-reset") safeModeReset = true;
        else if (arg == L"--rescue-preflight") cliRescuePreflight = true;
        else if (arg == L"--interactive-arm-rescue") cliInteractiveArmRescue = true;
        else if (arg == L"--rescue-cancel") cliRescueCancel = true;
        else if (arg == L"--ack-bitlocker") cliAckBitLocker = true;
        else if (arg == L"--no-reboot") cliNoReboot = true;
        else if (arg == L"--ticket" && i + 1 < argc) {
            cliTicket = zeropup::wideToUtf8(argv[++i]);
        }
    }

    if (cliStatus) {
        return zeropup::runStatusCli();
    }
    if (cliQuarantineList) {
        return zeropup::runQuarantineListCli();
    }
    if (cliQuarantineRestore) {
        return zeropup::runQuarantineRestoreCli(cliRestoreId);
    }
    if (cliScan) {
        return zeropup::runCliScan(cliScanPaths, cliScanClean, cliAutoYes);
    }
    if (checkSelfDef) {
        return zeropup::runCheckSelfDefense();
    }
    if (safeModeReset) {
        return zeropup::runSafeModeReset();
    }
    if (prepareMaint) {
        return zeropup::runPrepareMaintenance(true, cliTicket);
    }
    if (disableSelfDef) {
        return zeropup::runDisableSelfDefense(cliTicket);
    }
    if (interactiveStopSvc) {
        return zeropup::runInteractiveStopService();
    }
    if (interactiveUninstallSvc) {
        return zeropup::runInteractiveUninstallService();
    }
    if (cliRescuePreflight) {
        return zeropup::runRescuePreflightCli();
    }
    if (cliInteractiveArmRescue) {
        return zeropup::runInteractiveArmRescue(cliAckBitLocker, !cliNoReboot);
    }
    if (cliRescueCancel) {
        return zeropup::runRescueCancelCli();
    }

    std::string err;
    if (installSvc) {
        wchar_t exe[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        if (!zeropup::installWindowsService(exe, err)) {
            std::cerr << "Install failed: " << err << "\n";
            return 1;
        }
        return 0;
    }
    if (uninstallSvc) {
        if (zeropup::isServiceRunning()) {
            if (zeropup::runPrepareMaintenance(true, cliTicket) != 0) {
                std::cerr << "Uninstall blocked: Self-Defense requires interactive verification first.\n";
                return 1;
            }
        }
        const bool ok = zeropup::uninstallWindowsService(err);
        if (!ok) {
            std::cerr << "Uninstall failed: " << err << "\n";
            return 1;
        }
        if (zeropup::isRunningFromProgramFiles()) {
            zeropup::SelfDefense::setDirectoryHardened(zeropup::getExecutableDir(), false, true, nullptr);
        }
        zeropup::SelfDefense::setDirectoryHardened(zeropup::getDataDir(), false, false, nullptr);
        return 0;
    }
    if (startSvc) {
        if (!zeropup::isServiceInstalled() || !zeropup::startWindowsService(err)) {
            // Auto-register or repair service path/start-type if not yet installed or misconfigured
            wchar_t exe[MAX_PATH] = {};
            GetModuleFileNameW(nullptr, exe, MAX_PATH);
            if (!zeropup::installWindowsService(exe, err)) {
                std::cerr << "Start/Install service failed: " << err << "\n";
                return 1;
            }
        }
        return 0;
    }
    if (stopSvc) {
        if (zeropup::isServiceRunning()) {
            if (zeropup::runPrepareMaintenance(false, cliTicket) != 0) {
                std::cerr << "Stop service blocked: Self-Defense requires interactive verification first.\n";
                return 1;
            }
        }
        const bool ok = zeropup::stopWindowsService(err);
        if (!ok) {
            std::cerr << "Stop service failed: " << err << "\n";
            return 1;
        }
        if (zeropup::isRunningFromProgramFiles()) {
            zeropup::SelfDefense::setDirectoryHardened(zeropup::getExecutableDir(), false, true, nullptr);
        }
        zeropup::SelfDefense::setDirectoryHardened(zeropup::getDataDir(), false, false, nullptr);
        return 0;
    }

    if (debugForeground) {
        SetConsoleCtrlHandler(zeropup::consoleCtrlHandler, TRUE);
        zeropup::GuardDaemon daemon(false);
        if (daemon.init()) {
            daemon.run(zeropup::g_debugStop);
        }
        return 0;
    }

    // Default & production mode: run strictly as Windows LocalSystem Service (ZeroPUPGuardSvc)
    (void)serviceMode;
    std::mutex daemonPtrMutex;
    zeropup::GuardDaemon *activeDaemon = nullptr;
    return zeropup::runAsWindowsService(
            [&](const std::atomic<bool> &stopFlag) {
                zeropup::GuardDaemon daemon(true);
                if (daemon.init()) {
                    {
                        std::lock_guard<std::mutex> lock(daemonPtrMutex);
                        activeDaemon = &daemon;
                    }
                    daemon.run(stopFlag);
                    {
                        std::lock_guard<std::mutex> lock(daemonPtrMutex);
                        activeDaemon = nullptr;
                    }
                }
            },
            [&]() {
                std::lock_guard<std::mutex> lock(daemonPtrMutex);
                if (activeDaemon) {
                    activeDaemon->handlePreshutdownFinalCheck();
                }
            });
}
