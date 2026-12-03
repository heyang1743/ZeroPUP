#include "core/remediation/cleaner.h"
#include "common/logger.h"
#include "common/paths.h"
#include "core/inspect/lnk_parser.h"

#include <windows.h>
#include <comdef.h>
#include <psapi.h>
#include <taskschd.h>
#include <tlhelp32.h>

#include <filesystem>

namespace zeropup {

namespace {

int terminateProcessesByPathOrPid(const std::wstring &targetPath, uint32_t targetPid)
{
    int killed = 0;
    const std::wstring normTarget = toLowerWide(normalizePath(targetPath));

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32W pe {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == GetCurrentProcessId()) {
                continue;
            }
            bool match = (targetPid != 0 && pe.th32ProcessID == targetPid);
            if (!match && !normTarget.empty()) {
                HANDLE hQuery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hQuery) {
                    wchar_t buf[MAX_PATH * 2] = {};
                    DWORD sz = MAX_PATH * 2;
                    if (QueryFullProcessImageNameW(hQuery, 0, buf, &sz)) {
                        if (toLowerWide(normalizePath(buf)) == normTarget) {
                            match = true;
                        }
                    }
                    CloseHandle(hQuery);
                }
            }
            if (match) {
                HANDLE hTerm = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                if (hTerm) {
                    if (TerminateProcess(hTerm, 1)) {
                        WaitForSingleObject(hTerm, 1500);
                        ++killed;
                    }
                    CloseHandle(hTerm);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}

bool removeRegistryRunValue(const std::wstring &location, const std::wstring &valueName)
{
    HKEY root = nullptr;
    std::wstring subKey;
    if (location.starts_with(L"HKCU\\")) {
        root = HKEY_CURRENT_USER;
        subKey = location.substr(5);
    } else if (location.starts_with(L"HKLM\\")) {
        root = HKEY_LOCAL_MACHINE;
        subKey = location.substr(5);
    } else {
        return false;
    }
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegDeleteValueW(hKey, valueName.c_str());
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

bool removeIfeoDebugger(const std::wstring &subKeyPath)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKeyPath.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegDeleteValueW(hKey, L"Debugger");
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

bool disableAndDeleteService(const std::wstring &serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st {};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    bool deleted = DeleteService(svc) != FALSE;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return deleted;
}

bool deleteScheduledTask(const std::wstring &taskFullPath)
{
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    ITaskService *pService = nullptr;
    bool ok = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                IID_ITaskService, reinterpret_cast<void **>(&pService)))
            && pService) {
        VARIANT empty {};
        VariantInit(&empty);
        if (SUCCEEDED(pService->Connect(empty, empty, empty, empty))) {
            std::filesystem::path tp(taskFullPath);
            std::wstring folderStr = tp.parent_path().wstring();
            std::wstring taskName = tp.filename().wstring();
            if (folderStr.empty()) folderStr = L"\\";

            ITaskFolder *pFolder = nullptr;
            if (SUCCEEDED(pService->GetFolder(_bstr_t(folderStr.c_str()), &pFolder)) && pFolder) {
                ok = SUCCEEDED(pFolder->DeleteTask(_bstr_t(taskName.c_str()), 0));
                pFolder->Release();
            }
        }
        pService->Release();
    }
    if (needUninit) CoUninitialize();
    return ok;
}

} // namespace

Cleaner::Cleaner(QuarantineVault &vault)
    : m_vault(vault)
{
}

RemediationResult Cleaner::remediate(const DetectionHit &hit)
{
    RemediationResult res;
    res.hitId = hit.id;

    // 1. Browser shortcut hijack: strip malicious args in place, never delete the browser itself!
    if (hit.targetKind == TargetKind::ShortcutHijack) {
        if (!setShortcutArguments(hit.filePath, L"")) {
            res.success = false;
            res.summary = "Failed to strip hijacked arguments from shortcut";
            return res;
        }
        if (auto q = m_vault.recordShortcutRepair(hit)) {
            res.quarantineId = q->id;
        }
        res.success = true;
        res.summary = "Stripped hijacked launch arguments from shortcut (reversible via Quarantine)";
        logInfo("Cleaner", "Repaired shortcut: " + wideToUtf8(hit.filePath));
        return res;
    }

    std::string notes;

    // 2. Stop running processes using the target binary
    int killed = terminateProcessesByPathOrPid(hit.filePath, hit.pid);
    if (killed > 0) {
        notes += "Terminated " + std::to_string(killed) + " process(es). ";
        Sleep(100);
    }

    // 3. Remove persistence handle according to target kind
    bool persistenceRemoved = false;
    if (hit.targetKind == TargetKind::RegistryRun) {
        persistenceRemoved = removeRegistryRunValue(hit.location, hit.valueName);
        notes += persistenceRemoved ? "Removed startup registry value. " : "Could not remove startup registry value. ";
    } else if (hit.targetKind == TargetKind::IfeoHijack) {
        persistenceRemoved = removeIfeoDebugger(hit.location);
        notes += persistenceRemoved ? "Removed IFEO Debugger hijack. " : "Could not remove IFEO key (admin required). ";
    } else if (hit.targetKind == TargetKind::WindowsService) {
        persistenceRemoved = disableAndDeleteService(hit.location);
        notes += persistenceRemoved ? "Disabled & deleted service. " : "Could not delete service (admin required). ";
    } else if (hit.targetKind == TargetKind::ScheduledTask) {
        persistenceRemoved = deleteScheduledTask(hit.location);
        notes += persistenceRemoved ? "Deleted scheduled task. " : "Could not delete scheduled task. ";
    }

    // 4. Quarantine underlying file if it exists
    std::error_code ec;
    if (!hit.filePath.empty() && std::filesystem::is_regular_file(hit.filePath, ec)) {
        std::string qErr;
        if (auto q = m_vault.quarantineFile(hit, qErr)) {
            res.quarantineId = q->id;
            res.success = true;
            notes += "File moved to quarantine (" + q->id + ").";
        } else {
            res.success = persistenceRemoved;
            notes += "Quarantine warning: " + qErr;
        }
    } else {
        res.success = persistenceRemoved || (killed > 0);
        if (notes.empty()) {
            notes = "No file on disk to quarantine.";
        }
    }

    res.summary = notes;
    logInfo("Cleaner", "Remediated " + hit.displayName + ": " + notes);
    return res;
}

} // namespace zeropup
