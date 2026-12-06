#include "common/hardening.h"
#include "common/ipc_protocol.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "common/self_defense.h"
#include "core/engines/engine_registry.h"
#include "core/remediation/allowlist.h"
#include "core/remediation/cleaner.h"
#include "core/remediation/quarantine.h"
#include "core/rules/rule_store.h"
#include "core/scanner/scan_manager.h"
#include "core/scanner/system_enumerator.h"
#include "core/security/integrity_guard.h"
#include "core/security/system_hardening.h"
#include "guard/fs_monitor.h"
#include "guard/proc_monitor.h"
#include "guard/registry_monitor.h"
#include "guard/rpc_server.h"
#include "guard/service_host.h"

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace zeropup {

namespace {

constexpr const char *kAppVersion = "1.1.4";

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
        sealAllProtectedFiles();
        return true;
    }

    void run(const std::atomic<bool> &externalStop)
    {
        applySelfDefense();
        applyMonitors();

        m_rpc.start(kPipeName,
                [this](const std::string &method, const minijson::Value &params, bool callerIsAdmin,
                        int &errCode, std::string &errMsg) {
                    return handleRpc(method, params, callerIsAdmin, errCode, errMsg);
                });

        uint64_t lastIntegrityCheck = GetTickCount64();

        while (!externalStop.load() && !m_shutdownRequested.load()) {
            bool needReapply = false;
            bool selfDef = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                selfDef = m_config.selfDefenseEnabled && !m_maintenanceUnlocked;
                if (m_config.pausedUntilTick != 0 && GetTickCount64() >= m_config.pausedUntilTick) {
                    m_config.pausedUntilTick = 0;
                    m_config.protectionEnabled = true;
                    needReapply = true;
                }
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
        m_integrity.sealFile("guard_config.json", m_configPath);
        m_integrity.sealFile("allowlist.json", m_allowlistPath);
    }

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
                    || hit->ruleId.starts_with("HIJACK.Amsi.")) {
                TamperEvent ev;
                ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-"
                        + std::to_string(m_tamperSeq.fetch_add(1));
                ev.timestamp = currentTimestamp();
                ev.kind = hit->ruleId.starts_with("HIJACK.Amsi.") ? "amsi_tamper" : "registry_driver_hijack";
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

    minijson::Value handleRpc(const std::string &method, const minijson::Value &params,
            bool callerIsAdmin, int &errCode, std::string &errMsg)
    {
        if (method == "status.get") {
            auto snap = m_rules.snapshot();
            minijson::Value res = minijson::Value::object();
            res.set("version", kAppVersion);
            res.set("service_installed", isServiceInstalled());
            res.set("service_running", isServiceRunning());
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

            // v1.1.4 Windows native kernel/hardware anti-tamper baseline status
            const auto hard = querySystemHardeningStatus();
            res.set("hvci_enabled", hard.hvciEnabled);
            res.set("secure_boot_enabled", hard.secureBootEnabled);
            res.set("ucpd_enabled", hard.ucpdEnabled);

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

        if (method == "security.prepareMaintenance") {
            if (!callerIsAdmin) {
                errCode = -32001;
                errMsg = "Administrator privileges required for maintenance unlock";
                return minijson::Value::object();
            }
            logInfo("GuardDaemon", "Authorized maintenance unlock requested (upgrade/uninstall)");
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_maintenanceUnlocked = true;
            }
            applySelfDefense();
            // Explicitly ensure install & data dirs are unlocked for Inno Setup
            if (isRunningFromProgramFiles()) {
                SelfDefense::setDirectoryHardened(m_installDir, false, true, nullptr);
            }
            SelfDefense::setDirectoryHardened(m_dataDir, false, false, nullptr);
            setServiceSelfDefenseLock(false, nullptr);

            // Instruct any open ZeroPUPUI tray instance to release slint_cpp.dll and exit cleanly
            // unless caller explicitly asked to keep UI open (e.g. user clicked Stop Service in UI).
            if (!params.get("keep_ui").asBool(false)) {
                m_rpc.broadcastNotification("event.uiExitForMaintenance", minijson::Value::object());
            }

            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            return res;
        }

        if (method == "security.setSelfDefense") {
            const bool en = params.get("enabled").asBool(true);
            if (m_serviceMode && !en && !callerIsAdmin) {
                errCode = -32001;
                errMsg = "Administrator privileges required to disable Self-Defense";
                return minijson::Value::object();
            }
            {
                std::lock_guard<std::mutex> iLock(m_integrityOpMutex);
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_config.selfDefenseEnabled = en;
                    m_maintenanceUnlocked = false;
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
            if (action == "rollback") {
                auto r = m_cleaner.rollbackHijack(ev.hit);
                summary = r.summary;
                rebootReq = r.rebootRequired;
                ev.actionTaken = r.success ? "rolled_back" : "failed";
            } else if (action == "quarantine") {
                auto r = m_cleaner.remediate(ev.hit);
                summary = r.summary;
                rebootReq = r.rebootRequired;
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
            for (const auto &idVal : params.get("hit_ids").asArray()) {
                const std::string hid = idVal.asString();
                if (auto hit = m_scanner.findHitById(hid)) {
                    auto r = m_cleaner.remediate(*hit);
                    if (r.success) {
                        ++succeeded;
                        m_scanner.removeHitById(hid);
                    }
                    if (r.rebootRequired) {
                        anyRebootRequired = true;
                    }
                    minijson::Value item = minijson::Value::object();
                    item.set("hit_id", r.hitId);
                    item.set("success", r.success);
                    item.set("reboot_required", r.rebootRequired);
                    item.set("summary", r.summary);
                    item.set("quarantine_id", r.quarantineId);
                    resultsArr.push(std::move(item));
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("succeeded", succeeded);
            res.set("reboot_required", anyRebootRequired);
            res.set("results", std::move(resultsArr));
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
            bool ok = m_engines.setEngineEnabled(
                    params.get("id").asString(), params.get("enabled").asBool(true));
            minijson::Value res = minijson::Value::object();
            res.set("ok", ok);
            return res;
        }

        errCode = -32601;
        errMsg = "Unknown RPC method: " + method;
        return minijson::Value::object();
    }

    bool m_serviceMode = false;
    bool m_maintenanceUnlocked = false;
    std::wstring m_installDir;
    std::wstring m_dataDir;
    std::wstring m_rulesDir;
    std::wstring m_configPath;
    std::wstring m_allowlistPath;

    RuleStore m_rules;
    Allowlist m_allowlist;
    QuarantineVault m_quarantine;
    EngineRegistry m_engines;
    ScanManager m_scanner;
    Cleaner m_cleaner;
    IntegrityGuard m_integrity;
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

int runPrepareMaintenance(bool closeUi = true)
{
    // 1. Ask running LocalSystem service to unlock its own DACL, Service DACL, NTFS ACLs,
    //    and optionally ask ZeroPUPUI.exe to exit gracefully (for Inno Setup upgrade/uninstall).
    //    Uses FILE_FLAG_OVERLAPPED with a 3-second timeout so maintenance can NEVER hang!
    HANDLE hPipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED, nullptr);
    if (hPipe != INVALID_HANDLE_VALUE) {
        minijson::Value params = minijson::Value::object();
        if (!closeUi) {
            params.set("keep_ui", true);
        }
        auto req = makeRpcRequest(1, "security.prepareMaintenance", params);
        if (writePipeFrameOverlapped(hPipe, req.dump(), 3000)) {
            std::string reply;
            readPipeFrameOverlapped(hPipe, reply, 3000);
        }
        CloseHandle(hPipe);
        Sleep(250);
    }

    // 2. Signal ZeroPUPUI tray window directly when closing UI for upgrade/uninstall
    if (closeUi) {
        requestTrayUiGracefulExit();
    }

    // 3. Fallback local unlock (with SeTakeOwnershipPrivilege takeover) in case the service
    //    was already stopped/crashed while DACLs/ACLs were locked.
    setServiceSelfDefenseLock(false, nullptr);
    if (isRunningFromProgramFiles()) {
        SelfDefense::setDirectoryHardened(getExecutableDir(), false, true, nullptr);
    }
    SelfDefense::setDirectoryHardened(getDataDir(), false, false, nullptr);
    return 0;
}

int runDisableSelfDefense()
{
    // Invoked via UAC (runas) from non-elevated ZeroPUPUI when user explicitly toggles
    // Self-Defense OFF. Connects to LocalSystem pipe as elevated Administrator so
    // callerIsAdmin verification succeeds without weakening the RPC privilege boundary.
    HANDLE hPipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) {
        return 1;
    }
    minijson::Value params = minijson::Value::object();
    params.set("enabled", false);
    auto req = makeRpcRequest(1, "security.setSelfDefense", params);
    bool ok = false;
    if (writePipeFrameOverlapped(hPipe, req.dump(), 3000)) {
        std::string reply;
        if (readPipeFrameOverlapped(hPipe, reply, 3000)) {
            minijson::Value rv;
            if (minijson::parse(reply, rv) && rv.isObject() && !rv.contains("error")) {
                ok = rv.get("result").get("ok").asBool(false);
            }
        }
    }
    CloseHandle(hPipe);
    return ok ? 0 : 1;
}

int runCliQuickScan()
{
    RuleStore rules;
    std::string err;
    rules.loadFromDirectory(getRulesDir(), err);
    Allowlist allow;
    allow.load((std::filesystem::path(getDataDir()) / L"allowlist.json").wstring());
    EngineRegistry engines(rules, allow);
    ScanManager scanner(engines);

    std::atomic<bool> done { false };
    scanner.startQuickPupScan([&](const ScanProgress &p) {
        if (!p.running) done.store(true);
    });
    while (!done.load()) {
        Sleep(50);
    }
    auto p = scanner.progress();
    auto hits = scanner.results();
    std::cout << "ZeroPUP Quick PUP Scan complete: scanned=" << p.scannedItems
              << " detections=" << hits.size() << "\n";
    for (const auto &h : hits) {
        std::cout << "  [" << targetKindToString(h.targetKind) << "] "
                  << h.displayName << " | " << h.ruleId << " | " << h.evidence << "\n";
    }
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
    bool installSvc = false;
    bool uninstallSvc = false;
    bool startSvc = false;
    bool stopSvc = false;
    bool prepareMaint = false;
    bool disableSelfDef = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg(argv[i]);
        if (arg == L"--service") serviceMode = true;
        else if (arg == L"--debug-foreground") debugForeground = true;
        else if (arg == L"--scan-cli") cliScan = true;
        else if (arg == L"--install-service") installSvc = true;
        else if (arg == L"--uninstall-service") uninstallSvc = true;
        else if (arg == L"--start-service") startSvc = true;
        else if (arg == L"--stop-service") stopSvc = true;
        else if (arg == L"--prepare-maintenance") prepareMaint = true;
        else if (arg == L"--disable-self-defense") disableSelfDef = true;
    }

    if (cliScan) {
        return zeropup::runCliQuickScan();
    }
    if (prepareMaint) {
        return zeropup::runPrepareMaintenance();
    }
    if (disableSelfDef) {
        return zeropup::runDisableSelfDefense();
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
        zeropup::runPrepareMaintenance();
        const bool ok = zeropup::uninstallWindowsService(err);
        // Re-unlock directories after service has fully stopped so no final writes remain locked
        if (zeropup::isRunningFromProgramFiles()) {
            zeropup::SelfDefense::setDirectoryHardened(zeropup::getExecutableDir(), false, true, nullptr);
        }
        zeropup::SelfDefense::setDirectoryHardened(zeropup::getDataDir(), false, false, nullptr);
        if (!ok) {
            std::cerr << "Uninstall failed: " << err << "\n";
            return 1;
        }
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
        zeropup::runPrepareMaintenance(false);
        const bool ok = zeropup::stopWindowsService(err);
        if (zeropup::isRunningFromProgramFiles()) {
            zeropup::SelfDefense::setDirectoryHardened(zeropup::getExecutableDir(), false, true, nullptr);
        }
        zeropup::SelfDefense::setDirectoryHardened(zeropup::getDataDir(), false, false, nullptr);
        if (!ok) {
            std::cerr << "Stop service failed: " << err << "\n";
            return 1;
        }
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
    return zeropup::runAsWindowsService([](const std::atomic<bool> &stopFlag) {
        zeropup::GuardDaemon daemon(true);
        if (daemon.init()) {
            daemon.run(stopFlag);
        }
    });
}
