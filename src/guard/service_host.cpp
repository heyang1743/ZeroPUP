#include "guard/service_host.h"
#include "common/logger.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>

namespace zeropup {

namespace {

SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
SERVICE_STATUS g_svcStatus {};
std::atomic<bool> g_svcStop { false };
std::function<void(const std::atomic<bool> &)> g_svcRunner;
std::function<void()> g_svcPreshutdown;

bool enableTakeOwnershipPrivilege()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_TAKE_OWNERSHIP_NAME, &luid)) {
        TOKEN_PRIVILEGES tp {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE
                && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(hToken);
    return ok;
}

bool waitForServiceStopped(SC_HANDLE svc, DWORD timeoutMs)
{
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < deadline) {
        SERVICE_STATUS_PROCESS ssp {};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
            return false;
        }
        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            return true;
        }
        Sleep(100);
    }
    return false;
}

bool waitForServiceRunning(SC_HANDLE svc, DWORD timeoutMs, std::string &outError)
{
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < deadline) {
        SERVICE_STATUS_PROCESS ssp {};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
            outError = "QueryServiceStatusEx failed (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        if (ssp.dwCurrentState == SERVICE_RUNNING) {
            return true;
        }
        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            outError = "Service stopped during startup (win32ExitCode="
                    + std::to_string(ssp.dwWin32ExitCode) + ")";
            return false;
        }
        Sleep(100);
    }
    outError = "Timed out waiting for ZeroPUPGuardSvc to reach SERVICE_RUNNING";
    return false;
}

void reportSvcState(DWORD currentState, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0)
{
    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState = currentState;
    g_svcStatus.dwWin32ExitCode = win32ExitCode;
    g_svcStatus.dwWaitHint = waitHint;
    g_svcStatus.dwControlsAccepted = (currentState == SERVICE_START_PENDING)
            ? 0
            : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN);
    if (g_svcStatusHandle) {
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
    }
}

DWORD WINAPI svcCtrlHandlerEx(DWORD ctrlCode, DWORD, LPVOID, LPVOID)
{
    if (ctrlCode == SERVICE_CONTROL_PRESHUTDOWN) {
        reportSvcState(SERVICE_STOP_PENDING, NO_ERROR, 15000);
        if (g_svcPreshutdown) {
            g_svcPreshutdown();
        }
        g_svcStop.store(true);
        return NO_ERROR;
    }
    if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
        reportSvcState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        g_svcStop.store(true);
        return NO_ERROR;
    }
    if (ctrlCode == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI svcMain(DWORD, LPWSTR *)
{
    g_svcStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, svcCtrlHandlerEx, nullptr);
    if (!g_svcStatusHandle) return;

    reportSvcState(SERVICE_START_PENDING, NO_ERROR, 2000);
    g_svcStop.store(false);
    reportSvcState(SERVICE_RUNNING);

    if (g_svcRunner) {
        g_svcRunner(g_svcStop);
    }

    reportSvcState(SERVICE_STOPPED);
}

void configureScmRecovery(SC_HANDLE svc)
{
    SC_ACTION actions[3] = {
        { SC_ACTION_RESTART, 1000 }, // 1st kill/crash: restart in 1s
        { SC_ACTION_RESTART, 2000 }, // 2nd kill/crash: restart in 2s
        { SC_ACTION_RESTART, 5000 }, // Subsequent: restart in 5s
    };
    SERVICE_FAILURE_ACTIONSW sfa {};
    sfa.dwResetPeriod = 60;
    sfa.cActions = 3;
    sfa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

    SERVICE_FAILURE_ACTIONS_FLAG flag {};
    flag.fFailureActionsOnNonCrashFailures = TRUE;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);

    SERVICE_PRESHUTDOWN_INFO psi {};
    psi.dwPreshutdownTimeout = 15000; // 15s cap for Tier 2 preshutdown queue verification
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, &psi);
}

bool takeServiceOwnershipForAdmins(SC_HANDLE scm)
{
    enableTakeOwnershipPrivilege();
    SC_HANDLE svcOwner = OpenServiceW(scm, kServiceName, WRITE_OWNER);
    if (!svcOwner) {
        return false;
    }

    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    bool ok = false;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
        SECURITY_DESCRIPTOR sd {};
        if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)
                && SetSecurityDescriptorOwner(&sd, adminSid, FALSE)) {
            ok = SetServiceObjectSecurity(svcOwner, OWNER_SECURITY_INFORMATION, &sd) != FALSE;
        }
        FreeSid(adminSid);
    }
    CloseServiceHandle(svcOwner);
    return ok;
}

} // namespace

bool isServiceInstalled()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    bool installed = (svc != nullptr);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return installed;
}

bool isServiceRunning()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS_PROCESS ssp {};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
            running = (ssp.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

bool setServiceSelfDefenseLock(bool locked, std::string *outError, bool allowEmergencyTakeOwnership)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (outError) *outError = "OpenSCManagerW failed";
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, kServiceName, READ_CONTROL | WRITE_DAC);
    if (!svc && !locked && allowEmergencyTakeOwnership && GetLastError() == ERROR_ACCESS_DENIED) {
        // Emergency Safe-Mode physical recovery ONLY: take ownership as Administrator via SeTakeOwnershipPrivilege
        // so a forgotten PIN or crashed locked service can never permanently brick uninstallation.
        if (takeServiceOwnershipForAdmins(scm)) {
            svc = OpenServiceW(scm, kServiceName, READ_CONTROL | WRITE_DAC);
        }
    }
    if (!svc) {
        if (outError) *outError = "OpenServiceW(WRITE_DAC) failed (" + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }

    // Pure whitelist Protected DACL (D:P) — avoids `(D;;...;;;WD)` which would deny LocalSystem (SY)!
    // When locked:
    //   - SY (LocalSystem): GA (Full Control)
    //   - BA (Administrators): 0x0002019D = READ_CONTROL | QUERY_CONFIG | QUERY_STATUS |
    //       ENUMERATE_DEPENDENTS | INTERROGATE | SERVICE_START (0x10).
    //       Implicitly DENIES SERVICE_STOP, SERVICE_PAUSE_CONTINUE, SERVICE_CHANGE_CONFIG, DELETE, WRITE_DAC!
    //   - AU (Authenticated Users): 0x0002018D (Query status/config only).
    const wchar_t *sddl = locked
            ? L"D:P(A;;GA;;;SY)(A;;0x0002019D;;;BA)(A;;0x0002018D;;;AU)"
            : L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0002018D;;;AU)";

    PSECURITY_DESCRIPTOR sd = nullptr;
    bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        ok = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd) != FALSE;
        if (!ok && outError) {
            *outError = "SetServiceObjectSecurity failed (error " + std::to_string(GetLastError()) + ")";
        }
        LocalFree(sd);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (ok) {
        logInfo("ServiceHost", locked ? "Service DACL locked (whitelist D:P)" : "Service DACL unlocked");
    }
    return ok;
}

bool installWindowsService(const std::wstring &exePath, std::string &outError)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        outError = "Administrator privileges required to open Service Control Manager";
        return false;
    }
    std::wstring cmd = L"\"" + exePath + L"\" --service";
    SC_HANDLE svc = CreateServiceW(scm, kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        if (GetLastError() == ERROR_SERVICE_EXISTS) {
            // Upgrade path: ensure unlocked, update binary path & AUTO_START, refresh SCM recovery, and START!
            setServiceSelfDefenseLock(false, nullptr);
            svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
            if (!svc) {
                outError = "OpenServiceW failed during upgrade (error " + std::to_string(GetLastError()) + ")";
                CloseServiceHandle(scm);
                return false;
            }
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr, nullptr,
                    nullptr, nullptr, kServiceDisplayName);
            configureScmRecovery(svc);
            // If an older ZeroPUPGuardSvc instance is still running (e.g. upgraded from a different path),
            // stop it cleanly before starting so the newly installed binary actually takes over!
            SERVICE_STATUS_PROCESS ssp {};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                        reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)
                    && ssp.dwCurrentState != SERVICE_STOPPED) {
                SERVICE_STATUS st {};
                if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
                    waitForServiceStopped(svc, 8000);
                }
            }
            bool started = StartServiceW(svc, 0, nullptr) != FALSE
                    || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
            if (!started) {
                outError = "StartServiceW failed during upgrade (error " + std::to_string(GetLastError()) + ")";
            } else {
                started = waitForServiceRunning(svc, 8000, outError);
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return started;
        }
        outError = "CreateServiceW failed (error " + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_DESCRIPTIONW desc {};
    wchar_t descText[] = L"ZeroPUP lightweight user-mode PUP protection and on-demand cleanup service.";
    desc.lpDescription = descText;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    configureScmRecovery(svc);
    bool started = StartServiceW(svc, 0, nullptr) != FALSE
            || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    if (!started) {
        outError = "StartServiceW failed (error " + std::to_string(GetLastError()) + ")";
    } else {
        started = waitForServiceRunning(svc, 8000, outError);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return started;
}

bool uninstallWindowsService(std::string &outError)
{
    setServiceSelfDefenseLock(false, nullptr, false);
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "Administrator privileges required";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        DWORD openErr = GetLastError();
        CloseServiceHandle(scm);
        if (openErr == ERROR_SERVICE_DOES_NOT_EXIST) {
            return true;
        }
        outError = "OpenServiceW(DELETE) denied or failed (error " + std::to_string(openErr) + ")";
        return false;
    }
    SERVICE_STATUS st {};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    waitForServiceStopped(svc, 10000);
    bool ok = DeleteService(svc) != FALSE;
    if (!ok) {
        outError = "DeleteService failed (error " + std::to_string(GetLastError()) + ")";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool startWindowsService(std::string &outError)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "Administrator privileges required";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc && GetLastError() == ERROR_ACCESS_DENIED) {
        setServiceSelfDefenseLock(false, nullptr);
        svc = OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS);
    }
    if (!svc) {
        outError = "Service is not installed (error " + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }
    bool ok = StartServiceW(svc, 0, nullptr) != FALSE || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    if (!ok) {
        outError = "StartServiceW failed (error " + std::to_string(GetLastError()) + ")";
    } else {
        ok = waitForServiceRunning(svc, 8000, outError);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool stopWindowsService(std::string &outError)
{
    setServiceSelfDefenseLock(false, nullptr, false);
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "Administrator privileges required";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD openErr = GetLastError();
        if (openErr == ERROR_SERVICE_DOES_NOT_EXIST) {
            CloseServiceHandle(scm);
            return true;
        }
        if (openErr == ERROR_ACCESS_DENIED) {
            setServiceSelfDefenseLock(false, nullptr, false);
            svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
            openErr = GetLastError();
        }
        if (!svc) {
            outError = "OpenServiceW(STOP) failed (error " + std::to_string(openErr) + ")";
            CloseServiceHandle(scm);
            return false;
        }
    }
    SERVICE_STATUS st {};
    BOOL ctrlOk = ControlService(svc, SERVICE_CONTROL_STOP, &st);
    DWORD err = GetLastError();
    bool ok = (ctrlOk != FALSE) || (err == ERROR_SERVICE_NOT_ACTIVE);
    if (ok) {
        if (!waitForServiceStopped(svc, 10000)) {
            outError = "Timed out waiting for ZeroPUPGuardSvc to stop";
            ok = false;
        }
    } else {
        outError = "ControlService(STOP) failed (error " + std::to_string(err) + ")";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

int runAsWindowsService(
        std::function<void(const std::atomic<bool> &stopRequested)> onRun,
        std::function<void()> onPreshutdown)
{
    g_svcRunner = std::move(onRun);
    g_svcPreshutdown = std::move(onPreshutdown);
    wchar_t nameBuf[64];
    wcsncpy_s(nameBuf, kServiceName, _TRUNCATE);
    SERVICE_TABLE_ENTRYW table[] = {
        { nameBuf, svcMain },
        { nullptr, nullptr },
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}

} // namespace zeropup
