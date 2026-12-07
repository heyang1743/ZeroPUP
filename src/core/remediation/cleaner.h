#pragma once

#include "core/remediation/quarantine.h"
#include "core/types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace zeropup {

struct RemediationResult {
    bool success = false;
    bool rebootRequired = false;
    bool minifilterUnloaded = false;
    bool ring0ResistanceDetected = false;
    std::string resistanceReason;
    std::string hitId;
    std::string summary;
    std::string quarantineId;
};

struct PostWriteCheckResult {
    bool ring0ResistanceDetected = false;
    std::string reason;
};

// Executes ordered Tier 1 + Tier 2 atomic cleanup for a PUP/Hijack DetectionHit:
// Tier 1: Freeze process group via NtSuspendProcess -> batch terminate; privilege ownership takeover
//         for ACL-locked services, registry keys, and files.
// Tier 2: fltlib!FilterUnload minifilter hot-unload (OS allowlist guarded), surgical REG_MULTI_SZ
//         filter removal, reversible registry rollback, State-Separation-aware boot-time cleanup,
//         and post-write readback anti-tamper verification against active Ring-0 drivers.
class Cleaner
{
public:
    explicit Cleaner(QuarantineVault &vault);

    RemediationResult remediate(const DetectionHit &hit);

    // Explicitly roll back a real-time registry/driver hijack to its pre-hijack baselineValue
    // (and quarantine any newly dropped rogue binary when applicable).
    RemediationResult rollbackHijack(const DetectionHit &hit);

    // Pure unit-testable safety & verification helpers:
    static bool spliceMultiSzFilter(const std::vector<std::wstring> &existing,
            const std::wstring &targetFilter,
            const std::vector<std::string> &protectedFiltersLower,
            std::vector<std::wstring> &outRemaining);

    static std::vector<wchar_t> buildMultiSzBuffer(const std::vector<std::wstring> &items);

    static bool isPathAlreadyQueuedForBootDelete(
            const std::vector<std::wstring> &pendingOps, const std::wstring &win32Path);

    static bool canSafelyScheduleBootDelete(const std::wstring &win32Path, std::string &outReason);

    static bool canSafelyUnloadMinifilter(
            const std::wstring &filterName, const std::wstring &binaryPath, std::string &outReason);

    static bool tryUnloadMinifilter(
            const std::wstring &filterName, const std::wstring &binaryPath, std::string &outDetail);

    static PostWriteCheckResult evaluatePostWriteVerification(
            bool serviceExpectedDisabled,
            bool serviceKeyPresent,
            uint32_t readbackStartValue,
            bool bootDeleteScheduled,
            bool pathPresentInReadbackQueue);

    static std::vector<std::wstring> readAllPendingFileRenameOps();
    static size_t countPendingRebootCleanups();

    // Shared helpers also invoked during SERVICE_CONTROL_PRESHUTDOWN final verification:
    static bool ensureServiceDisabledAndVerify(
            const std::wstring &serviceName, bool &outRing0Tampered, std::string &outReason);
    static bool scheduleBootDeleteAndVerify(
            const std::wstring &win32Path, bool &outRing0Tampered, std::string &outError);

private:
    QuarantineVault &m_vault;
};

} // namespace zeropup
