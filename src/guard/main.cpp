#include "common/hardening.h"
#include "common/ipc_protocol.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "core/engines/engine_registry.h"
#include "core/remediation/allowlist.h"
#include "core/remediation/cleaner.h"
#include "core/remediation/quarantine.h"
#include "core/rules/rule_store.h"
#include "core/scanner/scan_manager.h"
#include "guard/fs_monitor.h"
#include "guard/proc_monitor.h"
#include "guard/rpc_server.h"
#include "guard/service_host.h"

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <unordered_map>

namespace zeropup {

namespace {

constexpr const char *kAppVersion = "2.0.0";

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

struct GuardConfig {
    bool protectionEnabled = true;
    bool fsMonitorEnabled = true;
    bool procMonitorEnabled = true;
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

    bool init()
    {
        const std::wstring dataDir = getDataDir();
        Logger::instance().init((std::filesystem::path(dataDir) / L"guard.log").wstring());
        logInfo("GuardDaemon", std::string("Starting ZeroPUPGuard v") + kAppVersion
                        + (m_serviceMode ? " [service]" : " [portable]"));

        std::string err;
        m_rulesDir = getRulesDir();
        if (!m_rules.loadFromDirectory(m_rulesDir, err)) {
            logWarn("GuardDaemon", "Rule load warning: " + err);
        }

        m_allowlist.load((std::filesystem::path(dataDir) / L"allowlist.json").wstring());
        m_quarantine.init((std::filesystem::path(dataDir) / L"Quarantine").wstring());

        m_configPath = (std::filesystem::path(dataDir) / L"guard_config.json").wstring();
        loadConfig();
        return true;
    }

    void run(const std::atomic<bool> &externalStop)
    {
        applyMonitors();

        m_rpc.start(kPipeName,
                [this](const std::string &method, const minijson::Value &params, int &errCode,
                        std::string &errMsg) {
                    return handleRpc(method, params, errCode, errMsg);
                });

        while (!externalStop.load() && !m_shutdownRequested.load()) {
            // Auto-resume if temporary 15-min pause expired
            bool needReapply = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (m_config.pausedUntilTick != 0 && GetTickCount64() >= m_config.pausedUntilTick) {
                    m_config.pausedUntilTick = 0;
                    m_config.protectionEnabled = true;
                    needReapply = true;
                }
            }
            if (needReapply) {
                applyMonitors();
            }
            Sleep(250);
        }

        m_fsMonitor.stop();
        m_procMonitor.stop();
        m_scanner.cancel();
        m_rpc.stop();
        logInfo("GuardDaemon", "ZeroPUPGuard stopped cleanly");
    }

private:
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
        minijson::Value dirs = minijson::Value::array();
        for (const auto &d : m_config.watchedDirs) {
            dirs.push(wideToUtf8(d));
        }
        v.set("watched_dirs", std::move(dirs));
        writeFileUtf8Atomic(m_configPath, v.dump());
    }

    void applyMonitors()
    {
        bool prot = false, fsOn = false, procOn = false;
        std::vector<std::wstring> dirs;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            prot = m_config.protectionEnabled && m_config.pausedUntilTick == 0;
            fsOn = prot && m_config.fsMonitorEnabled;
            procOn = prot && m_config.procMonitorEnabled;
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
    }

    void onFsFileDetected(const std::wstring &filePath)
    {
        std::filesystem::path p(filePath);
        std::wstring ext = toLowerWide(p.extension().wstring());
        ScanTarget target;
        target.kind = (ext == L".lnk") ? TargetKind::ShortcutHijack : TargetKind::File;
        target.displayName = wideToUtf8(p.filename().wstring());
        target.filePath = filePath;
        target.extraLocation = filePath;

        if (auto hit = m_engines.inspectTarget(target)) {
            recordGuardAlert("fs_monitor", std::move(*hit));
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
            // Suspend matched PUP process while waiting for user decision in UI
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
            int &errCode, std::string &errMsg)
    {
        if (method == "status.get") {
            auto snap = m_rules.snapshot();
            minijson::Value res = minijson::Value::object();
            res.set("version", kAppVersion);
            res.set("service_mode", m_serviceMode);
            res.set("service_installed", isServiceInstalled());
            res.set("service_running", isServiceRunning());
            res.set("elevated", isProcessElevated());
            res.set("data_dir", wideToUtf8(getDataDir()));
            res.set("rules_dir", wideToUtf8(m_rulesDir));
            res.set("rules_updated_at", snap.updatedAt);
            res.set("trusted_signers_count", static_cast<int>(snap.trustedSignersLower.size()));
            res.set("pup_rules_count",
                    static_cast<int>(snap.pupSigners.size() + snap.pupMetadata.size()
                            + snap.persistencePatterns.size()));
            res.set("quarantine_count", static_cast<int>(m_quarantine.list().size()));
            res.set("allowlist_count", static_cast<int>(m_allowlist.list().size()));
            res.set("scan_progress", progressToJson(m_scanner.progress()));

            {
                std::lock_guard<std::mutex> lock(m_mutex);
                int pausedMins = 0;
                if (m_config.pausedUntilTick > GetTickCount64()) {
                    pausedMins = static_cast<int>((m_config.pausedUntilTick - GetTickCount64() + 59999) / 60000);
                }
                res.set("protection_enabled", m_config.protectionEnabled && pausedMins == 0);
                res.set("fs_monitor_enabled", m_config.fsMonitorEnabled);
                res.set("proc_monitor_enabled", m_config.procMonitorEnabled);
                res.set("paused_minutes_left", pausedMins);
                res.set("pending_alerts_count", static_cast<int>(m_pendingAlerts.size()));
                res.set("events_count", static_cast<int>(m_events.size()));

                minijson::Value dirs = minijson::Value::array();
                for (const auto &d : m_config.watchedDirs) {
                    dirs.push(wideToUtf8(d));
                }
                res.set("watched_dirs", std::move(dirs));
            }
            return res;
        }

        if (method == "guard.setConfig") {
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
            const std::string action = params.get("action").asString(); // quarantine | allow_once | allowlist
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
            if (action == "quarantine") {
                auto r = m_cleaner.remediate(ev.hit);
                summary = r.summary;
                ev.actionTaken = r.success ? "quarantined" : "failed";
            } else if (action == "allowlist") {
                if (ev.hit.pid != 0) ProcMonitor::suspendProcess(ev.hit.pid, false);
                if (!ev.hit.sha256.empty()) {
                    m_allowlist.add("sha256", ev.hit.sha256, "Allowed from Guard alert: " + ev.hit.displayName);
                } else if (!ev.hit.filePath.empty()) {
                    m_allowlist.add("path", wideToUtf8(ev.hit.filePath), "Allowed from Guard alert");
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
            for (const auto &idVal : params.get("hit_ids").asArray()) {
                const std::string hid = idVal.asString();
                if (auto hit = m_scanner.findHitById(hid)) {
                    auto r = m_cleaner.remediate(*hit);
                    if (r.success) {
                        ++succeeded;
                        m_scanner.removeHitById(hid);
                    }
                    minijson::Value item = minijson::Value::object();
                    item.set("hit_id", r.hitId);
                    item.set("success", r.success);
                    item.set("summary", r.summary);
                    item.set("quarantine_id", r.quarantineId);
                    resultsArr.push(std::move(item));
                }
            }
            minijson::Value res = minijson::Value::object();
            res.set("succeeded", succeeded);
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
                if (!restored.sha256.empty()) {
                    m_allowlist.add("sha256", restored.sha256, "Restored from Quarantine: " + restored.displayName);
                } else if (!restored.originalPathUtf8.empty()) {
                    m_allowlist.add("path", restored.originalPathUtf8, "Restored from Quarantine");
                }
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
            auto added = m_allowlist.add(type, val, note);
            if (!removeHitId.empty()) {
                m_scanner.removeHitById(removeHitId);
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", true);
            res.set("id", added.id);
            return res;
        }

        if (method == "allowlist.remove") {
            bool removed = m_allowlist.remove(params.get("id").asString());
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

        if (method == "daemon.shutdown") {
            if (!m_serviceMode) {
                m_shutdownRequested.store(true);
            }
            minijson::Value res = minijson::Value::object();
            res.set("ok", !m_serviceMode);
            return res;
        }

        errCode = -32601;
        errMsg = "Unknown RPC method: " + method;
        return minijson::Value::object();
    }

    bool m_serviceMode = false;
    std::wstring m_rulesDir;
    std::wstring m_configPath;

    RuleStore m_rules;
    Allowlist m_allowlist;
    QuarantineVault m_quarantine;
    EngineRegistry m_engines;
    ScanManager m_scanner;
    Cleaner m_cleaner;
    FsMonitor m_fsMonitor;
    ProcMonitor m_procMonitor;
    RpcServer m_rpc;

    mutable std::mutex m_mutex;
    GuardConfig m_config;
    std::vector<GuardEvent> m_events;
    std::unordered_map<std::string, GuardEvent> m_pendingAlerts;
    std::atomic<uint64_t> m_eventSeq { 1 };
    std::atomic<bool> m_shutdownRequested { false };
};

std::atomic<bool> g_consoleStop { false };

BOOL WINAPI consoleCtrlHandler(DWORD ctrlType)
{
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_BREAK_EVENT) {
        g_consoleStop.store(true);
        return TRUE;
    }
    return FALSE;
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

} // namespace
} // namespace zeropup

int wmain(int argc, wchar_t *argv[])
{
    zeropup::applyProcessHardening();
    zeropup::enableDebugPrivilege();

    bool serviceMode = false;
    bool cliScan = false;
    bool installSvc = false;
    bool uninstallSvc = false;
    bool startSvc = false;
    bool stopSvc = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg(argv[i]);
        if (arg == L"--service") serviceMode = true;
        else if (arg == L"--scan-cli") cliScan = true;
        else if (arg == L"--install-service") installSvc = true;
        else if (arg == L"--uninstall-service") uninstallSvc = true;
        else if (arg == L"--start-service") startSvc = true;
        else if (arg == L"--stop-service") stopSvc = true;
    }

    if (cliScan) {
        return zeropup::runCliQuickScan();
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
        if (!zeropup::uninstallWindowsService(err)) {
            std::cerr << "Uninstall failed: " << err << "\n";
            return 1;
        }
        return 0;
    }
    if (startSvc) {
        return zeropup::startWindowsService(err) ? 0 : 1;
    }
    if (stopSvc) {
        return zeropup::stopWindowsService(err) ? 0 : 1;
    }

    // Single-instance mutex for ZeroPUPGuard
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\ZeroPUPGuardDaemonMutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        return 0;
    }

    if (serviceMode) {
        int rc = zeropup::runAsWindowsService([](const std::atomic<bool> &stopFlag) {
            zeropup::GuardDaemon daemon(true);
            if (daemon.init()) {
                daemon.run(stopFlag);
            }
        });
        if (hMutex) CloseHandle(hMutex);
        return rc;
    }

    // Portable background daemon mode (detached / hidden console safe)
    SetConsoleCtrlHandler(zeropup::consoleCtrlHandler, TRUE);
    zeropup::GuardDaemon daemon(false);
    if (daemon.init()) {
        daemon.run(zeropup::g_consoleStop);
    }
    if (hMutex) CloseHandle(hMutex);
    return 0;
}
