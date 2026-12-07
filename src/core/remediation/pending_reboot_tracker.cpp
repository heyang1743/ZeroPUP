#include "core/remediation/pending_reboot_tracker.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "core/remediation/cleaner.h"

#include <windows.h>

#include <algorithm>
#include <filesystem>

namespace zeropup {

namespace {

using NtQuerySystemInformationFn = LONG(NTAPI *)(ULONG, PVOID, ULONG, PULONG);

struct SystemTimeOfDayPrefix {
    LARGE_INTEGER BootTime;
    LARGE_INTEGER CurrentTime;
    LARGE_INTEGER TimeZoneBias;
    ULONG TimeZoneId;
    ULONG Reserved;
    ULONGLONG BootTimeBias;
    ULONGLONG SleepTimeBias;
};

bool isServiceStillActiveOrEnabled(const std::wstring &serviceName)
{
    if (serviceName.empty()) return false;
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false; // Key deleted / absent
    }
    DWORD type = 0;
    DWORD startVal = SERVICE_DISABLED;
    DWORD cb = sizeof(startVal);
    bool enabled = false;
    if (RegQueryValueExW(hKey, L"Start", nullptr, &type,
                reinterpret_cast<LPBYTE>(&startVal), &cb) == ERROR_SUCCESS
            && type == REG_DWORD) {
        enabled = (startVal != SERVICE_DISABLED);
    }
    RegCloseKey(hKey);
    return enabled;
}

} // namespace

uint64_t PendingRebootTracker::queryKernelBootId()
{
    auto fnQuery = reinterpret_cast<NtQuerySystemInformationFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (fnQuery) {
        SystemTimeOfDayPrefix info {};
        ULONG retLen = 0;
        constexpr ULONG kSystemTimeOfDayInformation = 3;
        if (fnQuery(kSystemTimeOfDayInformation, &info, sizeof(info), &retLen) == 0
                && info.BootTime.QuadPart > 0) {
            return static_cast<uint64_t>(info.BootTime.QuadPart);
        }
    }
    // Fallback: approximate boot FILETIME quantized to 10-second buckets
    FILETIME ft {};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli {};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint64_t uptime100ns = GetTickCount64() * 10000ULL;
    uint64_t boot100ns = (uli.QuadPart > uptime100ns) ? (uli.QuadPart - uptime100ns) : 1ULL;
    return boot100ns / 100000000ULL;
}

bool PendingRebootTracker::load(const std::wstring &filePath)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_filePath = filePath;
    m_entries.clear();

    std::string text;
    if (!readFileUtf8(filePath, text) || text.empty()) {
        return true;
    }

    minijson::Value root;
    if (!minijson::parse(text, root) || !root.isObject()) {
        logWarn("PendingRebootTracker", "Failed to parse pending_reboots.json; starting clean");
        return false;
    }

    for (const auto &v : root.get("entries").asArray()) {
        if (!v.isObject()) continue;
        PendingRebootEntry e;
        e.id = v.get("id").asString();
        e.displayName = v.get("display_name").asString();
        e.ruleId = v.get("rule_id").asString();
        e.serviceName = utf8ToWide(v.get("service_name").asString());
        e.filePath = normalizeNtDevicePath(utf8ToWide(v.get("file_path").asString()));
        e.queuedAt = v.get("queued_at").asString();
        e.queuedBootId = static_cast<uint64_t>(v.get("queued_boot_id").asInt64(0));
        e.ring0ResistanceDetected = v.get("ring0_resistance").asBool(false);
        e.status = v.get("status").asString("pending");
        e.reconciledAt = v.get("reconciled_at").asString();
        e.details = v.get("details").asString();
        if (!e.id.empty()) {
            m_entries.push_back(std::move(e));
        }
    }
    return true;
}

bool PendingRebootTracker::saveLocked() const
{
    if (m_filePath.empty()) return true;
    minijson::Value root = minijson::Value::object();
    root.set("version", 1);
    minijson::Value arr = minijson::Value::array();
    for (const auto &e : m_entries) {
        minijson::Value v = minijson::Value::object();
        v.set("id", e.id);
        v.set("display_name", e.displayName);
        v.set("rule_id", e.ruleId);
        v.set("service_name", wideToUtf8(e.serviceName));
        v.set("file_path", wideToUtf8(e.filePath));
        v.set("queued_at", e.queuedAt);
        v.set("queued_boot_id", static_cast<int64_t>(e.queuedBootId));
        v.set("ring0_resistance", e.ring0ResistanceDetected);
        v.set("status", e.status);
        v.set("reconciled_at", e.reconciledAt);
        v.set("details", e.details);
        arr.push(std::move(v));
    }
    root.set("entries", std::move(arr));
    return writeFileUtf8Atomic(m_filePath, root.dump());
}

void PendingRebootTracker::pruneVerifiedHistoryLocked()
{
    size_t verifiedCount = 0;
    std::vector<PendingRebootEntry> kept;
    kept.reserve(m_entries.size());
    // Entries are stored newest-first; keep ALL pending / survived_reboot + up to kMaxVerifiedHistory verified_cleaned
    for (auto &e : m_entries) {
        if (e.status == "verified_cleaned") {
            if (verifiedCount < kMaxVerifiedHistory) {
                ++verifiedCount;
                kept.push_back(std::move(e));
            }
        } else {
            kept.push_back(std::move(e));
        }
    }
    m_entries = std::move(kept);
}

bool PendingRebootTracker::recordPending(const DetectionHit &hit,
        bool ring0ResistanceDetected,
        const std::string &details,
        uint64_t bootId)
{
    if (bootId == 0) bootId = queryKernelBootId();
    const std::wstring normFile = normalizeNtDevicePath(hit.filePath);
    const std::wstring normFileLow = toLowerWide(normFile);
    std::wstring svcName;
    if (hit.targetKind == TargetKind::KernelDriver || hit.targetKind == TargetKind::MinifilterDriver
            || hit.targetKind == TargetKind::WindowsService
            || hit.targetKind == TargetKind::ServiceDllHijack) {
        svcName = hit.location;
    } else if (hit.targetKind == TargetKind::ClassFilterHijack) {
        svcName = hit.relatedService;
    }
    const std::wstring svcLow = toLowerWide(svcName);

    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &e : m_entries) {
        if (e.status == "verified_cleaned") continue;
        const bool sameFile = !normFileLow.empty() && toLowerWide(e.filePath) == normFileLow;
        const bool sameSvc = !svcLow.empty() && toLowerWide(e.serviceName) == svcLow;
        if (sameFile || sameSvc) {
            e.queuedAt = currentTimestamp();
            e.queuedBootId = bootId;
            e.status = "pending";
            e.ring0ResistanceDetected = e.ring0ResistanceDetected || ring0ResistanceDetected;
            if (!details.empty()) e.details = details;
            return saveLocked();
        }
    }

    PendingRebootEntry entry;
    entry.id = "rbt-" + std::to_string(GetTickCount64()) + "-" + std::to_string(m_seq++);
    entry.displayName = hit.displayName;
    entry.ruleId = hit.ruleId;
    entry.serviceName = svcName;
    entry.filePath = normFile;
    entry.queuedAt = currentTimestamp();
    entry.queuedBootId = bootId;
    entry.ring0ResistanceDetected = ring0ResistanceDetected;
    entry.status = "pending";
    entry.details = details;

    m_entries.insert(m_entries.begin(), std::move(entry));
    pruneVerifiedHistoryLocked();
    return saveLocked();
}

int PendingRebootTracker::reapplyPendingAtPreshutdown()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    int rechecked = 0;
    for (auto &e : m_entries) {
        if (e.status != "pending") continue;
        ++rechecked;

        bool svcTampered = false;
        std::string svcReason;
        if (!e.serviceName.empty()) {
            Cleaner::ensureServiceDisabledAndVerify(e.serviceName, svcTampered, svcReason);
        }

        bool bootTampered = false;
        std::string bootErr;
        if (!e.filePath.empty()) {
            std::error_code ec;
            if (std::filesystem::is_regular_file(e.filePath, ec)) {
                Cleaner::scheduleBootDeleteAndVerify(e.filePath, bootTampered, bootErr);
            }
        }

        if (svcTampered || bootTampered) {
            e.ring0ResistanceDetected = true;
            e.details = "PRESHUTDOWN final check detected Ring-0 tamper: "
                    + (svcTampered ? svcReason : bootErr);
        }
    }
    if (rechecked > 0) {
        saveLocked();
        logInfo("PendingRebootTracker", "PRESHUTDOWN final check re-verified "
                        + std::to_string(rechecked) + " pending Tier 2 item(s)");
    }
    return rechecked;
}

RebootReconcileReport PendingRebootTracker::reconcileAfterReboot(
        uint64_t currentBootId,
        const std::unordered_set<std::wstring> &loadedDriverPathsLower)
{
    if (currentBootId == 0) currentBootId = queryKernelBootId();
    std::lock_guard<std::mutex> lock(m_mutex);

    RebootReconcileReport report;
    bool changed = false;

    for (auto &e : m_entries) {
        if (e.status != "pending") continue;
        if (e.queuedBootId == 0 || e.queuedBootId == currentBootId) {
            continue; // Same boot session — do not reconcile before reboot!
        }

        std::error_code ec;
        const bool fileStillExists = !e.filePath.empty() && std::filesystem::is_regular_file(e.filePath, ec);
        const std::wstring lowPath = toLowerWide(normalizeNtDevicePath(e.filePath));
        const bool driverStillLoaded = !lowPath.empty() && loadedDriverPathsLower.count(lowPath) > 0;
        const bool svcStillEnabled = !e.serviceName.empty() && isServiceStillActiveOrEnabled(e.serviceName);

        e.reconciledAt = currentTimestamp();
        changed = true;

        if (!fileStillExists && !driverStillLoaded && !svcStillEnabled) {
            e.status = "verified_cleaned";
            e.ring0ResistanceDetected = false;
            e.details = "Post-reboot reconciliation confirmed file removed and driver unloaded.";
            ++report.verifiedCleanedCount;
        } else {
            e.status = "survived_reboot";
            e.ring0ResistanceDetected = true;
            std::string why;
            if (fileStillExists) why += "binary still on disk; ";
            if (driverStillLoaded) why += "driver still loaded in kernel; ";
            if (svcStillEnabled) why += "service Start reverted from Disabled; ";
            e.details = "Target survived reboot (" + why + "escalate to Tier 3 Safe Mode Rescue).";
            ++report.survivedRebootCount;
            report.survivedEntries.push_back(e);
        }
    }

    if (changed) {
        pruneVerifiedHistoryLocked();
        saveLocked();
    }

    if (report.survivedRebootCount > 0 && report.verifiedCleanedCount > 0) {
        report.summary = "Post-reboot check: " + std::to_string(report.verifiedCleanedCount)
                + " item(s) verified cleaned, " + std::to_string(report.survivedRebootCount)
                + " survived reboot (Ring-0 resistance — Safe Mode recommended).";
    } else if (report.survivedRebootCount > 0) {
        report.summary = "Post-reboot check: " + std::to_string(report.survivedRebootCount)
                + " stubborn driver(s) survived reboot (Ring-0 queue tamper — escalate to Safe Mode).";
    } else if (report.verifiedCleanedCount > 0) {
        report.summary = "Post-reboot check: " + std::to_string(report.verifiedCleanedCount)
                + " pending item(s) verified permanently removed.";
    }
    if (!report.summary.empty()) {
        m_lastSummary = report.summary;
        logInfo("PendingRebootTracker", report.summary);
    }
    return report;
}

std::vector<PendingRebootEntry> PendingRebootTracker::list() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_entries;
}

size_t PendingRebootTracker::pendingCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t n = 0;
    for (const auto &e : m_entries) {
        if (e.status == "pending") ++n;
    }
    return n;
}

size_t PendingRebootTracker::ring0ResistanceCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t n = 0;
    for (const auto &e : m_entries) {
        if (e.status == "survived_reboot" || (e.status == "pending" && e.ring0ResistanceDetected)) {
            ++n;
        }
    }
    return n;
}

std::string PendingRebootTracker::lastReconcileSummary() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_lastSummary;
}

} // namespace zeropup
