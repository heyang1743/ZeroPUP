#pragma once

#include "core/remediation/pending_reboot_tracker.h"
#include "core/remediation/quarantine.h"
#include "core/rules/rule_store.h"

#include <windows.h>

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace zeropup {

struct SafeModePreflightReport {
    bool isElevated = false;
    bool bcdeditAvailable = false;
    bool alreadyInSafeMode = false;
    bool bitlockerProtected = false;
    bool bitlockerCheckUncertain = false;
    std::string bitlockerStatusDetail;
    std::vector<std::string> activeRing0Obstacles;
    std::vector<std::string> rogueSafeBootEntries;
    size_t pendingTargetsCount = 0;
    bool canArmWithoutAck = false;
    std::string blockingReason;
};

struct RescueTargetItem {
    std::string id;
    std::string displayName;
    std::string ruleId;
    std::wstring serviceName;
    std::wstring filePath;
};

struct RescuePlan {
    int version = 1;
    std::string state = "idle"; // "idle" | "armed" | "executing" | "completed" | "failed" | "cancelled"
    std::string createdAt;
    uint64_t armedBootId = 0;
    int attempts = 0;
    bool writeDesktopReport = true;
    std::vector<RescueTargetItem> targets;
};

struct RescueItemOutcome {
    std::string displayName;
    std::string ruleId;
    std::wstring serviceName;
    std::wstring filePath;
    bool success = false;
    std::string quarantineId;
    std::string detail;
};

struct RescueReport {
    std::string executedAt;
    bool safeModeClearedFirst = false;
    bool bcdDeleteVerified = false;
    int succeededCount = 0;
    int failedCount = 0;
    std::string summary;
    std::vector<RescueItemOutcome> items;
};

// Command runner abstraction so unit tests can mock bcdedit.exe & manage-bde.exe without touching live BCD.
struct ProcessRunResult {
    bool launched = false;
    DWORD exitCode = 1;
    std::string output;
};

using ProcessRunnerFn = std::function<ProcessRunResult(const std::wstring &exePath, const std::wstring &args)>;
using RebootTriggerFn = std::function<bool(const std::wstring &reason, std::string &outError)>;

struct SafeModeRescueHooks {
    ProcessRunnerFn processRunner;
    RebootTriggerFn rebootTrigger;
    HKEY safeBootRoot = HKEY_LOCAL_MACHINE;
    std::wstring safeBootMinimalSubkey = L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal";
    HKEY servicesRoot = HKEY_LOCAL_MACHINE;
    std::wstring servicesSubkey = L"SYSTEM\\CurrentControlSet\\Services";
    std::wstring desktopReportDirOverride; // Non-empty in tests to avoid writing to real Desktop
    bool forceSafeModeForTest = false;
    bool skipLiveRing0ProbeForTest = false;
};

// Tier 3 Safe Mode Automated Zero-Lockout Rescue Manager:
//   - Hard-blocks BCD modification if BitLocker is enabled without explicit user acknowledgement.
//   - Seals rescue_plan.json with SHA-256 integrity inside SYSTEM-locked ProgramData\ZeroPUP.
//   - Executes Step 0 FIRST in Safe Mode (bcdedit /deletevalue {current} safeboot + remove temp SafeBoot key
//     + persist attempts=1) BEFORE touching any target file or service, guaranteeing zero boot-loop lockouts.
class SafeModeRescueManager
{
public:
    SafeModeRescueManager() = default;

    bool init(const std::wstring &planPath,
              const std::wstring &reportPath,
              SafeModeRescueHooks hooks = {});

    // Pure read-only preflight check (BitLocker, bcdedit availability, Ring-0 obstacles, rogue SafeBoot entries).
    SafeModePreflightReport runPreflight(
            const PendingRebootTracker &tracker,
            const RuleSnapshot &rules) const;

    // Build rescue target list from pending/survived_reboot Tier 2 tracker entries.
    static std::vector<RescueTargetItem> buildTargetsFromTracker(const PendingRebootTracker &tracker);

    // Secondary OS safety guardrail (refuses core Windows OS services & protected system binaries).
    static bool isTargetSafeForRescue(const RescueTargetItem &target,
                                      const RuleSnapshot &rules,
                                      std::string &outRefuseReason);

    // BitLocker status text parser (unit-testable across EN & ZH manage-bde output).
    static void parseManageBdeOutput(const std::string &output,
                                     bool &outProtected,
                                     std::string &outDetail);

    // Arm Tier 3 Safe Mode rescue (caller MUST have already verified v1.1.5 challenge ticket!).
    bool armRescue(const std::vector<RescueTargetItem> &targets,
                   const PendingRebootTracker &tracker,
                   const RuleSnapshot &rules,
                   bool acknowledgeBitLocker,
                   bool writeDesktopReport,
                   bool triggerReboot,
                   std::string &outError);

    // Cancel an armed Safe Mode rescue prior to rebooting.
    bool cancelArmedRescue(std::string &outError);

    // Invoked on GuardDaemon startup in Safe Mode (SM_CLEANBOOT != 0):
    // Executes Step 0 (clear safeboot & temp SafeBoot key FIRST) -> Step 1 (clean targets)
    // -> Step 2 (write battle report + reboot back to normal Windows desktop).
    bool executeInSafeModeIfArmed(QuarantineVault &vault,
                                  const RuleSnapshot &rules,
                                  RescueReport &outReport);

    // Normal-mode startup hygiene: remove any leftover temporary SafeBoot\Minimal\ZeroPUPGuardSvc key.
    void reconcileNormalBootCleanup();

    RescuePlan currentPlan() const;
    RescueReport lastReport() const;
    bool isArmed() const;

private:
    bool loadPlanLocked();
    bool savePlanLocked() const;
    bool loadReportLocked();
    bool saveReportLocked() const;

    ProcessRunResult runSystemTool(const std::wstring &toolName, const std::wstring &args) const;
    bool clearSafeBootBcdWithRetries(bool &outVerified) const;
    bool registerTempSafeBootServiceKey() const;
    bool removeTempSafeBootServiceKey() const;
    std::vector<std::string> detectRogueSafeBootEntries(
            const std::vector<RescueTargetItem> &targets,
            const RuleSnapshot &rules) const;
    void stripRogueSafeBootEntries(const std::vector<std::string> &entries) const;
    void writeDesktopBattleReport(const RescueReport &rep) const;

    mutable std::mutex m_mutex;
    std::wstring m_planPath;
    std::wstring m_reportPath;
    SafeModeRescueHooks m_hooks;
    RescuePlan m_plan;
    RescueReport m_lastReport;
};

} // namespace zeropup
