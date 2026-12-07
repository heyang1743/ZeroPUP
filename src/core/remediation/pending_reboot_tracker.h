#pragma once

#include "core/types.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace zeropup {

struct PendingRebootEntry {
    std::string id;
    std::string displayName;
    std::string ruleId;
    std::wstring serviceName;
    std::wstring filePath;
    std::string queuedAt;
    uint64_t queuedBootId = 0;
    bool ring0ResistanceDetected = false;
    std::string status; // "pending" | "verified_cleaned" | "survived_reboot"
    std::string reconciledAt;
    std::string details;
};

struct RebootReconcileReport {
    int verifiedCleanedCount = 0;
    int survivedRebootCount = 0;
    std::vector<PendingRebootEntry> survivedEntries;
    std::string summary;
};

// Persistent cross-reboot Tier 2 ledger (C:\ProgramData\ZeroPUP\pending_reboots.json):
//   1. Records locked drivers/files scheduled for boot-time removal with the exact kernel BootTime.
//   2. Re-verifies & re-applies Start=4 + PendingFileRenameOperations during SERVICE_CONTROL_PRESHUTDOWN.
//   3. Reconciles after the next Windows reboot to confirm whether targets were truly eliminated
//      or survived due to active Ring-0 kernel queue stripping (escalating to Tier 3 Safe Mode).
class PendingRebootTracker
{
public:
    static constexpr size_t kMaxVerifiedHistory = 20;

    // Queries the constant 64-bit Windows kernel BootTime for the current boot session.
    static uint64_t queryKernelBootId();

    bool load(const std::wstring &filePath);

    bool recordPending(const DetectionHit &hit,
            bool ring0ResistanceDetected,
            const std::string &details,
            uint64_t bootId = 0);

    // Invoked during SERVICE_CONTROL_PRESHUTDOWN to re-verify/re-write all pending Tier 2 entries
    // before Windows closes the registry and reboots.
    int reapplyPendingAtPreshutdown();

    // Invoked on GuardDaemon startup to reconcile entries queued in a PREVIOUS boot session.
    RebootReconcileReport reconcileAfterReboot(
            uint64_t currentBootId,
            const std::unordered_set<std::wstring> &loadedDriverPathsLower);

    std::vector<PendingRebootEntry> list() const;
    size_t pendingCount() const;
    size_t ring0ResistanceCount() const;
    std::string lastReconcileSummary() const;

private:
    bool saveLocked() const;
    void pruneVerifiedHistoryLocked();

    mutable std::mutex m_mutex;
    std::wstring m_filePath;
    std::vector<PendingRebootEntry> m_entries;
    std::string m_lastSummary;
    uint64_t m_seq = 1;
};

} // namespace zeropup
