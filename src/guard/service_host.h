#pragma once

#include <atomic>
#include <functional>
#include <string>

namespace zeropup {

inline constexpr const wchar_t *kServiceName = L"ZeroPUPGuardSvc";
inline constexpr const wchar_t *kServiceDisplayName = L"ZeroPUP Guard Service";

bool isServiceInstalled();
bool isServiceRunning();
bool installWindowsService(const std::wstring &exePath, std::string &outError);
bool uninstallWindowsService(std::string &outError);
bool startWindowsService(std::string &outError);
bool stopWindowsService(std::string &outError);

// Lock or unlock the Windows Service DACL against unauthorized `sc stop` / `sc config` / `sc delete`.
// allowEmergencyTakeOwnership must ONLY be true in Safe Mode physical recovery (--safe-mode-reset).
bool setServiceSelfDefenseLock(bool locked, std::string *outError = nullptr,
        bool allowEmergencyTakeOwnership = false);

// Enter SCM service dispatcher; calls onRun(stopFlag) while running.
// Optional onPreshutdown runs during SERVICE_CONTROL_PRESHUTDOWN before registry flush & reboot.
int runAsWindowsService(
        std::function<void(const std::atomic<bool> &stopRequested)> onRun,
        std::function<void()> onPreshutdown = nullptr);

} // namespace zeropup
