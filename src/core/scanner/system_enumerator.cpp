#include "core/scanner/system_enumerator.h"
#include "common/paths.h"

#include <windows.h>
#include <comdef.h>
#include <psapi.h>
#include <shlobj.h>
#include <taskschd.h>
#include <tlhelp32.h>

#include <filesystem>
#include <unordered_set>

namespace zeropup {

namespace {

void enumRegRunKey(
        HKEY root, const std::wstring &rootLabel, const std::wstring &subKey, std::vector<ScanTarget> &out)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }

    DWORD index = 0;
    wchar_t nameBuf[512];
    BYTE dataBuf[4096];
    while (true) {
        DWORD nameLen = 512;
        DWORD dataLen = sizeof(dataBuf);
        DWORD type = 0;
        LONG rc = RegEnumValueW(hKey, index++, nameBuf, &nameLen, nullptr, &type, dataBuf, &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
            continue;
        }
        std::wstring valName(nameBuf, nameLen);
        std::wstring rawCmd(reinterpret_cast<const wchar_t *>(dataBuf), dataLen / sizeof(wchar_t));
        while (!rawCmd.empty() && rawCmd.back() == L'\0') {
            rawCmd.pop_back();
        }
        ScanTarget t;
        t.kind = TargetKind::RegistryRun;
        t.displayName = wideToUtf8(valName);
        t.commandLine = rawCmd;
        t.filePath = extractExecutableFromCommandLine(rawCmd);
        t.extraLocation = rootLabel + L"\\" + subKey;
        t.extraValueName = valName;
        out.push_back(std::move(t));
    }
    RegCloseKey(hKey);
}

void enumIfeo(std::vector<ScanTarget> &out)
{
    const std::wstring baseKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, baseKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }

    DWORD idx = 0;
    wchar_t subName[256];
    while (true) {
        DWORD subLen = 256;
        if (RegEnumKeyExW(hKey, idx++, subName, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring fullSub = baseKey + L"\\" + subName;
        HKEY hSub = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, KEY_READ, &hSub) == ERROR_SUCCESS) {
            wchar_t dbg[1024] = {};
            DWORD cb = sizeof(dbg);
            DWORD type = 0;
            if (RegQueryValueExW(hSub, L"Debugger", nullptr, &type, reinterpret_cast<LPBYTE>(dbg), &cb)
                            == ERROR_SUCCESS
                    && (type == REG_SZ || type == REG_EXPAND_SZ)) {
                std::wstring rawCmd(dbg);
                ScanTarget t;
                t.kind = TargetKind::IfeoHijack;
                t.displayName = wideToUtf8(subName);
                t.commandLine = rawCmd;
                t.filePath = extractExecutableFromCommandLine(rawCmd);
                t.extraLocation = fullSub;
                t.extraValueName = L"Debugger";
                out.push_back(std::move(t));
            }
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hKey);
}

void enumTaskFolderRecursive(ITaskFolder *folder, std::vector<ScanTarget> &out, int depth)
{
    if (!folder || depth > 5) return;

    IRegisteredTaskCollection *tasks = nullptr;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            IRegisteredTask *task = nullptr;
            if (SUCCEEDED(tasks->get_Item(_variant_t(i), &task)) && task) {
                BSTR bPath = nullptr;
                BSTR bName = nullptr;
                task->get_Path(&bPath);
                task->get_Name(&bName);
                std::wstring taskPath = bPath ? bPath : L"";
                std::wstring taskName = bName ? bName : L"";
                if (bPath) SysFreeString(bPath);
                if (bName) SysFreeString(bName);

                // Skip built-in Microsoft OS task tree for speed & low noise
                std::wstring lowPath = toLowerWide(taskPath);
                if (!lowPath.starts_with(L"\\microsoft\\windows\\")) {
                    ITaskDefinition *def = nullptr;
                    if (SUCCEEDED(task->get_Definition(&def)) && def) {
                        IActionCollection *actions = nullptr;
                        if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                            LONG actCount = 0;
                            actions->get_Count(&actCount);
                            for (LONG j = 1; j <= actCount; ++j) {
                                IAction *act = nullptr;
                                if (SUCCEEDED(actions->get_Item(j, &act)) && act) {
                                    TASK_ACTION_TYPE atype {};
                                    act->get_Type(&atype);
                                    if (atype == TASK_ACTION_EXEC) {
                                        IExecAction *exec = nullptr;
                                        if (SUCCEEDED(act->QueryInterface(IID_IExecAction,
                                                    reinterpret_cast<void **>(&exec)))
                                                && exec) {
                                            BSTR bExe = nullptr;
                                            BSTR bArgs = nullptr;
                                            exec->get_Path(&bExe);
                                            exec->get_Arguments(&bArgs);
                                            std::wstring exe = bExe ? bExe : L"";
                                            std::wstring args = bArgs ? bArgs : L"";
                                            if (bExe) SysFreeString(bExe);
                                            if (bArgs) SysFreeString(bArgs);

                                            ScanTarget t;
                                            t.kind = TargetKind::ScheduledTask;
                                            t.displayName = wideToUtf8(taskName);
                                            t.commandLine = exe + (args.empty() ? L"" : L" " + args);
                                            t.filePath = extractExecutableFromCommandLine(exe);
                                            t.extraLocation = taskPath;
                                            out.push_back(std::move(t));
                                            exec->Release();
                                        }
                                    }
                                    act->Release();
                                }
                            }
                            actions->Release();
                        }
                        def->Release();
                    }
                }
                task->Release();
            }
        }
        tasks->Release();
    }

    ITaskFolderCollection *subFolders = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &subFolders)) && subFolders) {
        LONG count = 0;
        subFolders->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            ITaskFolder *sub = nullptr;
            if (SUCCEEDED(subFolders->get_Item(_variant_t(i), &sub)) && sub) {
                BSTR bName = nullptr;
                sub->get_Name(&bName);
                std::wstring nm = bName ? toLowerWide(bName) : L"";
                if (bName) SysFreeString(bName);
                if (nm != L"microsoft") {
                    enumTaskFolderRecursive(sub, out, depth + 1);
                }
                sub->Release();
            }
        }
        subFolders->Release();
    }
}

void enumScheduledTasks(std::vector<ScanTarget> &out)
{
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    ITaskService *pService = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                IID_ITaskService, reinterpret_cast<void **>(&pService)))
            && pService) {
        VARIANT empty {};
        VariantInit(&empty);
        if (SUCCEEDED(pService->Connect(empty, empty, empty, empty))) {
            ITaskFolder *rootFolder = nullptr;
            if (SUCCEEDED(pService->GetFolder(_bstr_t(L"\\"), &rootFolder)) && rootFolder) {
                enumTaskFolderRecursive(rootFolder, out, 0);
                rootFolder->Release();
            }
        }
        pService->Release();
    }
    if (needUninit) CoUninitialize();
}

void enumWindowsServices(std::vector<ScanTarget> &out)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;

    DWORD bytesNeeded = 0;
    DWORD servicesReturned = 0;
    DWORD resumeHandle = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            nullptr, 0, &bytesNeeded, &servicesReturned, &resumeHandle, nullptr);
    if (bytesNeeded == 0) {
        CloseServiceHandle(scm);
        return;
    }

    std::vector<BYTE> buf(bytesNeeded);
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buf.data(), bytesNeeded, &bytesNeeded, &servicesReturned, &resumeHandle, nullptr)) {
        auto *svcs = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW *>(buf.data());
        std::vector<BYTE> cfgBuf(4096);
        for (DWORD i = 0; i < servicesReturned; ++i) {
            SC_HANDLE hSvc = OpenServiceW(scm, svcs[i].lpServiceName, SERVICE_QUERY_CONFIG);
            if (!hSvc) continue;
            DWORD cfgNeeded = 0;
            if (QueryServiceConfigW(hSvc, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfgBuf.data()),
                        static_cast<DWORD>(cfgBuf.size()), &cfgNeeded)) {
                auto *cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(cfgBuf.data());
                std::wstring binPath = cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"";
                std::wstring exe = extractExecutableFromCommandLine(binPath);
                std::wstring exeLow = toLowerWide(exe);

                // Skip core svchost / System32 inbox services for fast PUP triage
                if (exeLow.find(L"\\windows\\system32\\svchost.exe") == std::wstring::npos
                        && !exe.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::WindowsService;
                    t.displayName = wideToUtf8(svcs[i].lpDisplayName ? svcs[i].lpDisplayName : svcs[i].lpServiceName);
                    t.commandLine = binPath;
                    t.filePath = exe;
                    t.extraLocation = svcs[i].lpServiceName;
                    out.push_back(std::move(t));
                }
            }
            CloseServiceHandle(hSvc);
        }
    }
    CloseServiceHandle(scm);
}

void enumShortcutsInDir(const std::wstring &dirPath, int maxDepth, std::vector<ScanTarget> &out)
{
    std::error_code ec;
    if (!std::filesystem::exists(dirPath, ec)) return;

    auto opt = std::filesystem::directory_options::skip_permission_denied;
    for (auto it = std::filesystem::recursive_directory_iterator(dirPath, opt, ec);
            it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        if (it.depth() > maxDepth) {
            it.disable_recursion_pending();
            continue;
        }
        if (!it->is_regular_file(ec)) continue;
        std::wstring ext = toLowerWide(it->path().extension().wstring());
        if (ext == L".lnk") {
            ScanTarget t;
            t.kind = TargetKind::ShortcutHijack;
            t.displayName = wideToUtf8(it->path().filename().wstring());
            t.filePath = it->path().wstring();
            t.extraLocation = t.filePath;
            out.push_back(std::move(t));
        }
    }
}

void enumShortcuts(std::vector<ScanTarget> &out)
{
    auto scanKnown = [&](REFKNOWNFOLDERID id, int depth) {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
            std::wstring path(p);
            CoTaskMemFree(p);
            enumShortcutsInDir(path, depth, out);
        }
    };
    scanKnown(FOLDERID_Desktop, 1);
    scanKnown(FOLDERID_PublicDesktop, 1);
    scanKnown(FOLDERID_Startup, 1);
    scanKnown(FOLDERID_CommonStartup, 1);
    scanKnown(FOLDERID_Programs, 2);

    // Taskbar pinned shortcuts
    PWSTR appData = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &appData)) && appData) {
        std::wstring tb = std::wstring(appData) + L"\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar";
        CoTaskMemFree(appData);
        enumShortcutsInDir(tb, 1, out);
    }
}

void enumRunningProcesses(std::vector<ScanTarget> &out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    std::unordered_set<std::wstring> seenPaths;
    PROCESSENTRY32W pe {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == GetCurrentProcessId()) continue;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!hProc) continue;
            wchar_t buf[MAX_PATH * 2] = {};
            DWORD sz = MAX_PATH * 2;
            if (QueryFullProcessImageNameW(hProc, 0, buf, &sz)) {
                std::wstring full = normalizePath(buf);
                std::wstring low = toLowerWide(full);
                if (seenPaths.insert(low).second) {
                    ScanTarget t;
                    t.kind = TargetKind::Process;
                    t.displayName = wideToUtf8(pe.szExeFile);
                    t.filePath = full;
                    t.pid = pe.th32ProcessID;
                    out.push_back(std::move(t));
                }
            }
            CloseHandle(hProc);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

bool isScannableExtension(const std::wstring &extLower)
{
    return extLower == L".exe" || extLower == L".dll" || extLower == L".msi"
            || extLower == L".lnk" || extLower == L".bat" || extLower == L".cmd"
            || extLower == L".ps1" || extLower == L".scr";
}

} // namespace

std::vector<ScanTarget> enumerateQuickPupTargets()
{
    std::vector<ScanTarget> targets;
    targets.reserve(256);

    enumRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", targets);
    enumRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", targets);
    enumIfeo(targets);
    enumScheduledTasks(targets);
    enumWindowsServices(targets);
    enumShortcuts(targets);
    enumRunningProcesses(targets);

    return targets;
}

std::vector<ScanTarget> enumerateDirectoryTargets(const std::wstring &dirPath)
{
    std::vector<ScanTarget> out;
    std::error_code ec;
    std::filesystem::path root(dirPath);
    if (!std::filesystem::exists(root, ec)) {
        return out;
    }
    if (std::filesystem::is_regular_file(root, ec)) {
        std::wstring ext = toLowerWide(root.extension().wstring());
        ScanTarget t;
        t.kind = (ext == L".lnk") ? TargetKind::ShortcutHijack : TargetKind::File;
        t.displayName = wideToUtf8(root.filename().wstring());
        t.filePath = root.wstring();
        t.extraLocation = t.filePath;
        out.push_back(std::move(t));
        return out;
    }

    auto opt = std::filesystem::directory_options::skip_permission_denied;
    for (auto it = std::filesystem::recursive_directory_iterator(root, opt, ec);
            it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        if (!it->is_regular_file(ec)) continue;
        std::wstring ext = toLowerWide(it->path().extension().wstring());
        if (!isScannableExtension(ext)) continue;

        ScanTarget t;
        t.kind = (ext == L".lnk") ? TargetKind::ShortcutHijack : TargetKind::File;
        t.displayName = wideToUtf8(it->path().filename().wstring());
        t.filePath = it->path().wstring();
        t.extraLocation = t.filePath;
        out.push_back(std::move(t));
    }
    return out;
}

} // namespace zeropup
