#pragma once

#include "core/remediation/quarantine.h"
#include "core/types.h"

#include <string>
#include <vector>

namespace zeropup {

struct RemediationResult {
    bool success = false;
    bool rebootRequired = false;
    std::string hitId;
    std::string summary;
    std::string quarantineId;
};

// Executes ordered Tier 1 + Tier 2 atomic cleanup for a PUP/Hijack DetectionHit:
// Tier 1: Freeze process group via NtSuspendProcess -> batch terminate; privilege ownership takeover
//         for ACL-locked services, registry keys, and files.
// Tier 2: Surgical REG_MULTI_SZ filter removal (with immutable OS filter allowlist), reversible
//         registry rollback, and safe disable-then-MOVEFILE_DELAY_UNTIL_REBOOT boot-time cleanup.
class Cleaner
{
public:
    explicit Cleaner(QuarantineVault &vault);

    RemediationResult remediate(const DetectionHit &hit);

    // Explicitly roll back a real-time registry/driver hijack to its pre-hijack baselineValue
    // (and quarantine any newly dropped rogue binary when applicable).
    RemediationResult rollbackHijack(const DetectionHit &hit);

    // Pure unit-testable safety helpers:
    static bool spliceMultiSzFilter(const std::vector<std::wstring> &existing,
            const std::wstring &targetFilter,
            const std::vector<std::string> &protectedFiltersLower,
            std::vector<std::wstring> &outRemaining);

    static std::vector<wchar_t> buildMultiSzBuffer(const std::vector<std::wstring> &items);

    static bool isPathAlreadyQueuedForBootDelete(
            const std::vector<std::wstring> &pendingOps, const std::wstring &win32Path);

    static bool canSafelyScheduleBootDelete(const std::wstring &win32Path, std::string &outReason);

    static size_t countPendingRebootCleanups();

private:
    QuarantineVault &m_vault;
};

} // namespace zeropup
