#include "guard/service_host.h"
#include "common/logger.h"

#include <windows.h>

#include <atomic>

namespace zeropup {

namespace {

SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
SERVICE_STATUS g_svcStatus {};
std::atomic<bool> g_svcStop { false };
std::function<void(const std::atomic<bool> &)> g_svcRunner;

void reportSvcState(DWORD currentState, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0)
{
    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState = currentState;
    g_svcStatus.dwWin32ExitCode = win32ExitCode;
    g_svcStatus.dwWaitHint = waitHint;
    g_svcStatus.dwControlsAccepted = (currentState == SERVICE_START_PENDING)
            ? 0
            : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    if (g_svcStatusHandle) {
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
    }
}

void WINAPI svcCtrlHandler(DWORD ctrlCode)
{
    if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
        reportSvcState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        g_svcStop.store(true);
    }
}

void WINAPI svcMain(DWORD, LPWSTR *)
{
    g_svcStatusHandle = RegisterServiceCtrlHandlerW(kServiceName, svcCtrlHandler);
    if (!g_svcStatusHandle) return;

    reportSvcState(SERVICE_START_PENDING, NO_ERROR, 2000);
    g_svcStop.store(false);
    reportSvcState(SERVICE_RUNNING);

    if (g_svcRunner) {
        g_svcRunner(g_svcStop);
    }

    reportSvcState(SERVICE_STOPPED);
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
            CloseServiceHandle(scm);
            return true;
        }
        outError = "CreateServiceW failed (error " + std::to_string(GetLastError()) + ")";
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_DESCRIPTIONW desc {};
    wchar_t descText[] = L"ZeroPUP lightweight user-mode PUP protection and on-demand cleanup service.";
    desc.lpDescription = descText;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool uninstallWindowsService(std::string &outError)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "Administrator privileges required";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        CloseServiceHandle(scm);
        return true;
    }
    SERVICE_STATUS st {};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    Sleep(300);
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
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START);
    if (!svc) {
        outError = "Service is not installed";
        CloseServiceHandle(scm);
        return false;
    }
    bool ok = StartServiceW(svc, 0, nullptr) != FALSE || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    if (!ok) {
        outError = "StartServiceW failed (error " + std::to_string(GetLastError()) + ")";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool stopWindowsService(std::string &outError)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "Administrator privileges required";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP);
    if (!svc) {
        CloseServiceHandle(scm);
        return true;
    }
    SERVICE_STATUS st {};
    bool ok = ControlService(svc, SERVICE_CONTROL_STOP, &st) != FALSE
            || GetLastError() == ERROR_SERVICE_NOT_ACTIVE;
    if (!ok) {
        outError = "ControlService(STOP) failed";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

int runAsWindowsService(std::function<void(const std::atomic<bool> &stopRequested)> onRun)
{
    g_svcRunner = std::move(onRun);
    wchar_t nameBuf[64];
    wcsncpy_s(nameBuf, kServiceName, _TRUNCATE);
    SERVICE_TABLE_ENTRYW table[] = {
        { nameBuf, svcMain },
        { nullptr, nullptr },
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}

} // namespace zeropup
