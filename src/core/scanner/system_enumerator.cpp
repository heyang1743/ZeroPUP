#include "core/scanner/system_enumerator.h"
#include "common/paths.h"
#include "core/inspect/assoc_resolver.h"

#include <windows.h>
#include <comdef.h>
#include <fltuser.h>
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

bool readRegStringValue(HKEY hKey, const wchar_t *valueName, std::wstring &out)
{
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_SZ && type != REG_EXPAND_SZ) || cb == 0) {
        return false;
    }
    std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return false;
    }
    buf.resize(cb / sizeof(wchar_t));
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    out = std::move(buf);
    return !out.empty();
}

bool readRegDwordValue(HKEY hKey, const wchar_t *valueName, DWORD &out)
{
    DWORD type = 0;
    DWORD cb = sizeof(DWORD);
    DWORD val = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb)
                    == ERROR_SUCCESS
            && type == REG_DWORD) {
        out = val;
        return true;
    }
    return false;
}

std::vector<std::wstring> readRegMultiSzValue(HKEY hKey, const wchar_t *valueName)
{
    std::vector<std::wstring> items;
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_MULTI_SZ && type != REG_SZ) || cb < sizeof(wchar_t)) {
        return items;
    }
    std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return items;
    }
    const wchar_t *p = buf.data();
    while (*p != L'\0') {
        std::wstring entry(p);
        if (!entry.empty()) items.push_back(entry);
        p += entry.size() + 1;
    }
    return items;
}

std::wstring lookupServiceDriverBinary(const std::wstring &serviceName)
{
    if (serviceName.empty()) return {};
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
    HKEY hSvc = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hSvc) != ERROR_SUCCESS) {
        return resolveKernelDriverPath(L"", serviceName, 1);
    }
    DWORD svcType = 1;
    readRegDwordValue(hSvc, L"Type", svcType);
    std::wstring rawImg;
    readRegStringValue(hSvc, L"ImagePath", rawImg);
    RegCloseKey(hSvc);
    return resolveKernelDriverPath(rawImg, serviceName, svcType);
}

void enumServicesAndDriversDeep(std::vector<ScanTarget> &out)
{
    HKEY hServices = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hServices)
            != ERROR_SUCCESS) {
        return;
    }

    std::unordered_set<std::wstring> seenDriverPathsLower;
    DWORD idx = 0;
    wchar_t nameBuf[256];
    while (true) {
        DWORD nameLen = 256;
        if (RegEnumKeyExW(hServices, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring svcName(nameBuf, nameLen);
        HKEY hSvc = nullptr;
        if (RegOpenKeyExW(hServices, svcName.c_str(), 0, KEY_READ, &hSvc) != ERROR_SUCCESS) {
            continue;
        }

        DWORD svcType = 0;
        readRegDwordValue(hSvc, L"Type", svcType);
        std::wstring rawImg;
        readRegStringValue(hSvc, L"ImagePath", rawImg);
        std::wstring dispName;
        if (!readRegStringValue(hSvc, L"DisplayName", dispName) || dispName.starts_with(L"@")) {
            dispName = svcName;
        }

        // 1. Kernel / File System Driver (Type 1 or 2)
        if (svcType == 1 || svcType == 2) {
            std::wstring resolved = resolveKernelDriverPath(rawImg, svcName, svcType);
            if (!resolved.empty()) {
                seenDriverPathsLower.insert(toLowerWide(resolved));
                ScanTarget t;
                t.kind = TargetKind::KernelDriver;
                t.displayName = wideToUtf8(svcName);
                t.filePath = resolved;
                t.commandLine = rawImg;
                t.extraLocation = svcName;
                t.extraValueName = L"ImagePath";
                t.serviceType = svcType;
                out.push_back(std::move(t));
            }
        } else if ((svcType & 0x30u) != 0) {
            // 2. Win32 service — check ImagePath (abnormal svchost.exe) + Parameters\ServiceDll / ServiceMain + PPLhost metadata
            std::wstring exe = normalizeNtDevicePath(extractExecutableFromCommandLine(rawImg));
            std::wstring exeLow = toLowerWide(exe);
            bool hasServiceDll = false;

            DWORD launchProtected = 0;
            readRegDwordValue(hSvc, L"LaunchProtected", launchProtected);
            std::wstring objName;
            readRegStringValue(hSvc, L"ObjectName", objName);
            const std::wstring objLow = toLowerWide(objName);
            bool hasDebugPriv = false;
            for (const auto &priv : readRegMultiSzValue(hSvc, L"RequiredPrivileges")) {
                if (toLowerWide(priv) == L"sedebugprivilege") {
                    hasDebugPriv = true;
                    break;
                }
            }

            // PPLhost Path 2 guard: svchost.exe launched from outside System32/SysWOW64 (e.g. downgraded signed svchost)
            const bool isSvchostBinary = (exeLow == L"svchost.exe" || exeLow.ends_with(L"\\svchost.exe"));
            if (isSvchostBinary && !exe.empty() && !isUnderWindowsSystemDir(exe)) {
                ScanTarget t;
                t.kind = TargetKind::WindowsService;
                t.displayName = wideToUtf8(dispName);
                t.commandLine = rawImg;
                t.filePath = exe;
                t.extraLocation = svcName;
                t.extraValueName = L"ImagePath";
                t.extraMeta = L"abnormal_svchost_path";
                t.serviceType = svcType;
                out.push_back(std::move(t));
            }

            std::wstring serviceMain;
            HKEY hParams = nullptr;
            if (RegOpenKeyExW(hSvc, L"Parameters", 0, KEY_READ, &hParams) == ERROR_SUCCESS) {
                readRegStringValue(hParams, L"ServiceMain", serviceMain);
                std::wstring meta = L"ppl=" + std::to_wstring(launchProtected)
                        + L";obj=" + objLow
                        + L";debug=" + (hasDebugPriv ? L"1" : L"0")
                        + L";main=" + toLowerWide(serviceMain);

                std::wstring rawDll;
                if (readRegStringValue(hParams, L"ServiceDll", rawDll)) {
                    hasServiceDll = true;
                    std::wstring resolvedDll = normalizeNtDevicePath(rawDll);
                    ScanTarget t;
                    t.kind = TargetKind::ServiceDllHijack;
                    t.displayName = wideToUtf8(svcName) + " (ServiceDll)";
                    t.filePath = resolvedDll;
                    t.commandLine = rawDll;
                    t.extraLocation = svcName;
                    t.extraValueName = L"ServiceDll";
                    t.extraMeta = meta;
                    t.serviceType = svcType;
                    out.push_back(std::move(t));
                } else if (!serviceMain.empty()
                        && toLowerWide(serviceMain) == L"weruireportsilentprocessexit") {
                    ScanTarget t;
                    t.kind = TargetKind::ServiceDllHijack;
                    t.displayName = wideToUtf8(svcName) + " (ServiceMain)";
                    t.filePath = exe;
                    t.commandLine = serviceMain;
                    t.extraLocation = svcName;
                    t.extraValueName = L"ServiceMain";
                    t.extraMeta = meta;
                    t.serviceType = svcType;
                    out.push_back(std::move(t));
                }
                RegCloseKey(hParams);
            }

            if (!hasServiceDll && exeLow.find(L"\\windows\\system32\\svchost.exe") == std::wstring::npos
                    && !exe.empty() && !(isSvchostBinary && !isUnderWindowsSystemDir(exe))) {
                ScanTarget t;
                t.kind = TargetKind::WindowsService;
                t.displayName = wideToUtf8(dispName);
                t.commandLine = rawImg;
                t.filePath = exe;
                t.extraLocation = svcName;
                t.extraValueName = L"ImagePath";
                t.serviceType = svcType;
                out.push_back(std::move(t));
            }
        }

        RegCloseKey(hSvc);
    }
    RegCloseKey(hServices);

    // 3. Merge live in-memory loaded kernel drivers not already discovered via Services registry
    for (auto &drv : enumerateLoadedKernelDrivers()) {
        std::wstring low = toLowerWide(drv.filePath);
        if (!low.empty() && seenDriverPathsLower.insert(low).second) {
            out.push_back(std::move(drv));
        }
    }
}

void enumClassFilters(std::vector<ScanTarget> &out)
{
    static constexpr const wchar_t *kClassGuids[] = {
        L"{4d36e967-e325-11ce-bfc1-08002be10318}", // DiskDrive
        L"{71a27cdd-812a-11d0-bec7-08002be2092f}", // Volume
        L"{4d36e96b-e325-11ce-bfc1-08002be10318}", // Keyboard
        L"{4d36e96f-e325-11ce-bfc1-08002be10318}", // Mouse
        L"{4d36e972-e325-11ce-bfc1-08002be10318}", // Net
        L"{36fc9e60-c465-11cf-8056-444553540000}", // USB
    };
    static constexpr const wchar_t *kFilterVals[] = { L"UpperFilters", L"LowerFilters" };

    for (const wchar_t *guid : kClassGuids) {
        std::wstring sub = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + guid;
        HKEY hCls = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hCls) != ERROR_SUCCESS) {
            continue;
        }
        for (const wchar_t *valName : kFilterVals) {
            auto filters = readRegMultiSzValue(hCls, valName);
            for (const auto &flt : filters) {
                ScanTarget t;
                t.kind = TargetKind::ClassFilterHijack;
                t.displayName = wideToUtf8(flt) + " (" + wideToUtf8(valName) + ")";
                t.filePath = lookupServiceDriverBinary(flt);
                t.commandLine = flt;
                t.extraLocation = L"HKLM\\" + sub;
                t.extraValueName = valName;
                t.extraMeta = flt; // backing service/filter name
                out.push_back(std::move(t));
            }
        }
        RegCloseKey(hCls);
    }
}

void enumDeepRegistryHijacks(std::vector<ScanTarget> &out)
{
    // 1. Winlogon Shell & Userinit
    {
        const std::wstring sub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            for (const wchar_t *valName : { L"Shell", L"Userinit" }) {
                std::wstring val;
                if (readRegStringValue(hKey, valName, val)) {
                    ScanTarget t;
                    t.kind = TargetKind::RegistryHijack;
                    t.displayName = "Winlogon\\" + wideToUtf8(valName);
                    t.commandLine = val;
                    t.filePath = extractExecutableFromCommandLine(val);
                    t.extraLocation = L"HKLM\\" + sub;
                    t.extraValueName = valName;
                    t.baselineValue = (wcscmp(valName, L"Shell") == 0)
                            ? L"explorer.exe"
                            : L"C:\\Windows\\system32\\userinit.exe,";
                    out.push_back(std::move(t));
                }
            }
            RegCloseKey(hKey);
        }
    }

    // 2. AppInit_DLLs (64-bit & WOW6432Node)
    for (const wchar_t *sub : {
                 L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                 L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
         }) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            std::wstring dlls;
            DWORD loadFlag = 0;
            readRegDwordValue(hKey, L"LoadAppInit_DLLs", loadFlag);
            if (readRegStringValue(hKey, L"AppInit_DLLs", dlls) && !dlls.empty()) {
                // Trim spaces
                size_t first = dlls.find_first_not_of(L" \t,;");
                if (first != std::wstring::npos && (loadFlag != 0 || dlls.find(L".dll") != std::wstring::npos)) {
                    ScanTarget t;
                    t.kind = TargetKind::RegistryHijack;
                    t.displayName = "AppInit_DLLs";
                    t.commandLine = dlls;
                    t.filePath = extractExecutableFromCommandLine(dlls);
                    t.extraLocation = std::wstring(L"HKLM\\") + sub;
                    t.extraValueName = L"AppInit_DLLs";
                    out.push_back(std::move(t));
                }
            }
            RegCloseKey(hKey);
        }
    }

    // 3. AppCertDlls
    {
        const std::wstring sub = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls";
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD idx = 0;
            wchar_t vName[256];
            BYTE data[2048];
            while (true) {
                DWORD vLen = 256;
                DWORD dLen = sizeof(data);
                DWORD type = 0;
                LONG rc = RegEnumValueW(hKey, idx++, vName, &vLen, nullptr, &type, data, &dLen);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
                std::wstring val(reinterpret_cast<const wchar_t *>(data), dLen / sizeof(wchar_t));
                while (!val.empty() && val.back() == L'\0') val.pop_back();
                if (!val.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::RegistryHijack;
                    t.displayName = "AppCertDlls\\" + wideToUtf8(std::wstring(vName, vLen));
                    t.commandLine = val;
                    t.filePath = normalizeNtDevicePath(val);
                    t.extraLocation = L"HKLM\\" + sub;
                    t.extraValueName = std::wstring(vName, vLen);
                    out.push_back(std::move(t));
                }
            }
            RegCloseKey(hKey);
        }
    }

    // 4. Print\Monitors
    {
        const std::wstring baseSub = L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors";
        HKEY hBase = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, baseSub.c_str(), 0, KEY_READ, &hBase) == ERROR_SUCCESS) {
            DWORD idx = 0;
            wchar_t monName[256];
            while (true) {
                DWORD mLen = 256;
                if (RegEnumKeyExW(hBase, idx++, monName, &mLen, nullptr, nullptr, nullptr, nullptr)
                        != ERROR_SUCCESS) {
                    break;
                }
                std::wstring mSub = baseSub + L"\\" + std::wstring(monName, mLen);
                HKEY hMon = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, mSub.c_str(), 0, KEY_READ, &hMon) == ERROR_SUCCESS) {
                    std::wstring drv;
                    if (readRegStringValue(hMon, L"Driver", drv)) {
                        std::wstring resolved = normalizeNtDevicePath(drv);
                        if (resolved.find(L'\\') == std::wstring::npos) {
                            wchar_t sysBuf[MAX_PATH] = {};
                            UINT slen = GetSystemDirectoryW(sysBuf, MAX_PATH);
                            if (slen > 0) resolved = std::wstring(sysBuf, slen) + L"\\" + resolved;
                        }
                        ScanTarget t;
                        t.kind = TargetKind::RegistryHijack;
                        t.displayName = "PrintMonitor\\" + wideToUtf8(std::wstring(monName, mLen));
                        t.commandLine = drv;
                        t.filePath = resolved;
                        t.extraLocation = L"HKLM\\" + mSub;
                        t.extraValueName = L"Driver";
                        out.push_back(std::move(t));
                    }
                    RegCloseKey(hMon);
                }
            }
            RegCloseKey(hBase);
        }
    }
}

void enumComHijacksForSid(HKEY root, const std::wstring &rootLabel, const std::wstring &clsidBase,
        std::vector<ScanTarget> &out)
{
    HKEY hUserClsid = nullptr;
    if (RegOpenKeyExW(root, clsidBase.c_str(), 0, KEY_READ, &hUserClsid) != ERROR_SUCCESS) {
        return;
    }

    DWORD idx = 0;
    wchar_t clsidBuf[128];
    while (true) {
        DWORD cLen = 128;
        if (RegEnumKeyExW(hUserClsid, idx++, clsidBuf, &cLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring clsid(clsidBuf, cLen);
        if (clsid.size() < 10 || clsid.front() != L'{') continue;

        // Only inspect per-user CLSID entries that OVERRIDE an existing HKLM system COM class!
        std::wstring hklmPath = L"SOFTWARE\\Classes\\CLSID\\" + clsid;
        HKEY hSysClsid = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, hklmPath.c_str(), 0, KEY_READ, &hSysClsid)
                != ERROR_SUCCESS) {
            continue;
        }
        RegCloseKey(hSysClsid);

        for (const wchar_t *srvKey : { L"InprocServer32", L"LocalServer32" }) {
            std::wstring relSub = clsid + L"\\" + srvKey;
            HKEY hSrv = nullptr;
            if (RegOpenKeyExW(hUserClsid, relSub.c_str(), 0, KEY_READ, &hSrv) == ERROR_SUCCESS) {
                std::wstring rawPath;
                if (readRegStringValue(hSrv, L"", rawPath)) {
                    std::wstring exe = extractExecutableFromCommandLine(rawPath);
                    if (!exe.empty()) {
                        ScanTarget t;
                        t.kind = TargetKind::ComHijack;
                        t.displayName = "COM " + wideToUtf8(clsid);
                        t.commandLine = rawPath;
                        t.filePath = normalizeNtDevicePath(exe);
                        t.extraLocation = rootLabel + L"\\" + clsidBase + L"\\" + relSub;
                        t.extraValueName = L"";
                        t.extraMeta = clsid;
                        out.push_back(std::move(t));
                    }
                }
                RegCloseKey(hSrv);
            }
        }
    }
    RegCloseKey(hUserClsid);
}

void enumUserChoiceForSid(HKEY root, const std::wstring &rootLabel, const std::wstring &prefix,
        std::vector<ScanTarget> &out)
{
    for (const auto &spec : watchedDefaultAppAssociations()) {
        std::wstring relSub = spec.isUrlProtocol
                ? (std::wstring(L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\")
                          + spec.label + L"\\UserChoice")
                : (std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\")
                          + spec.label + L"\\UserChoice");
        std::wstring fullSub = prefix.empty() ? relSub : (prefix + L"\\" + relSub);
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(root, fullSub.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
            continue;
        }
        std::wstring progId;
        if (readRegStringValue(hKey, L"ProgId", progId) && !progId.empty()) {
            const ProgIdResolution resolved = resolveProgIdForSid(prefix, progId);
            ScanTarget t;
            t.kind = TargetKind::UserChoiceHijack;
            t.displayName = "UserChoice (" + wideToUtf8(spec.label) + " / "
                    + assocCategoryDisplayName(wideToUtf8(spec.category)) + ")";
            t.commandLine = progId;
            t.filePath = resolved.executablePath;
            t.extraLocation = rootLabel + L"\\" + fullSub;
            t.extraValueName = L"ProgId";
            t.extraMeta = std::wstring(L"assoc=") + spec.label + L";cat=" + spec.category
                    + (resolved.isUwpApp ? L";uwp=1" : L";uwp=0");
            out.push_back(std::move(t));
        }
        RegCloseKey(hKey);
    }
}

void enumDesktopContextMenuRoot(HKEY root, const std::wstring &rootLabel, const std::wstring &classesSub,
        const std::wstring &sid, std::vector<ScanTarget> &out)
{
    // 1. Directory\Background\shell\<verb>\command
    const std::wstring shellBase = classesSub + L"\\Directory\\Background\\shell";
    HKEY hShell = nullptr;
    if (RegOpenKeyExW(root, shellBase.c_str(), 0, KEY_READ, &hShell) == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t verbBuf[256];
        while (true) {
            DWORD len = 256;
            if (RegEnumKeyExW(hShell, idx++, verbBuf, &len, nullptr, nullptr, nullptr, nullptr)
                    != ERROR_SUCCESS) {
                break;
            }
            std::wstring verb(verbBuf, len);
            std::wstring cmdSub = verb + L"\\command";
            HKEY hCmd = nullptr;
            if (RegOpenKeyExW(hShell, cmdSub.c_str(), 0, KEY_READ, &hCmd) == ERROR_SUCCESS) {
                std::wstring rawCmd;
                if (readRegStringValue(hCmd, L"", rawCmd) && !rawCmd.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::DesktopShellHijack;
                    t.displayName = "Desktop Menu: " + wideToUtf8(verb);
                    t.commandLine = rawCmd;
                    t.filePath = normalizeNtDevicePath(extractExecutableFromCommandLine(rawCmd));
                    t.extraLocation = rootLabel + L"\\" + shellBase + L"\\" + verb;
                    t.extraValueName = L"";
                    t.extraMeta = L"desktop_context_menu";
                    out.push_back(std::move(t));
                }
                RegCloseKey(hCmd);
            }
        }
        RegCloseKey(hShell);
    }

    // 2. Directory\Background\shellex\ContextMenuHandlers\<handler>
    const std::wstring shellexBase = classesSub + L"\\Directory\\Background\\shellex\\ContextMenuHandlers";
    HKEY hShellex = nullptr;
    if (RegOpenKeyExW(root, shellexBase.c_str(), 0, KEY_READ, &hShellex) == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t nameBuf[256];
        while (true) {
            DWORD len = 256;
            if (RegEnumKeyExW(hShellex, idx++, nameBuf, &len, nullptr, nullptr, nullptr, nullptr)
                    != ERROR_SUCCESS) {
                break;
            }
            std::wstring handlerName(nameBuf, len);
            std::wstring clsid;
            if (handlerName.size() >= 10 && handlerName.front() == L'{') {
                clsid = handlerName;
            } else {
                HKEY hSub = nullptr;
                if (RegOpenKeyExW(hShellex, handlerName.c_str(), 0, KEY_READ, &hSub) == ERROR_SUCCESS) {
                    readRegStringValue(hSub, L"", clsid);
                    RegCloseKey(hSub);
                }
            }
            if (clsid.size() >= 10 && clsid.front() == L'{') {
                std::wstring rawCmd;
                std::wstring dllPath = resolveClsidBackingPath(sid, clsid, &rawCmd);
                if (!dllPath.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::DesktopShellHijack;
                    t.displayName = "Desktop ShellEx: " + wideToUtf8(handlerName);
                    t.commandLine = rawCmd.empty() ? clsid : rawCmd;
                    t.filePath = dllPath;
                    t.extraLocation = rootLabel + L"\\" + shellexBase + L"\\" + handlerName;
                    t.extraValueName = L"";
                    t.extraMeta = L"desktop_context_menu;clsid=" + clsid;
                    out.push_back(std::move(t));
                }
            }
        }
        RegCloseKey(hShellex);
    }
}

void enumDesktopNamespaceKey(HKEY root, const std::wstring &rootLabel, const std::wstring &nsSub,
        const std::wstring &sid, std::vector<ScanTarget> &out)
{
    HKEY hNs = nullptr;
    if (RegOpenKeyExW(root, nsSub.c_str(), 0, KEY_READ, &hNs) != ERROR_SUCCESS) {
        return;
    }
    DWORD idx = 0;
    wchar_t keyBuf[128];
    while (true) {
        DWORD len = 128;
        if (RegEnumKeyExW(hNs, idx++, keyBuf, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring clsid(keyBuf, len);
        if (clsid.size() < 10 || clsid.front() != L'{') continue;

        std::wstring label;
        HKEY hItem = nullptr;
        if (RegOpenKeyExW(hNs, clsid.c_str(), 0, KEY_READ, &hItem) == ERROR_SUCCESS) {
            readRegStringValue(hItem, L"", label);
            RegCloseKey(hItem);
        }

        std::wstring rawCmd;
        std::wstring backingPath = resolveClsidBackingPath(sid, clsid, &rawCmd);

        ScanTarget t;
        t.kind = TargetKind::DesktopShellHijack;
        t.displayName = label.empty() ? ("Desktop Icon " + wideToUtf8(clsid))
                                      : ("Desktop Icon: " + wideToUtf8(label));
        t.commandLine = rawCmd.empty() ? label : rawCmd;
        t.filePath = backingPath;
        t.extraLocation = rootLabel + L"\\" + nsSub + L"\\" + clsid;
        t.extraValueName = L"";
        t.extraMeta = L"desktop_namespace;clsid=" + clsid;
        out.push_back(std::move(t));
    }
    RegCloseKey(hNs);
}

void enumDesktopPoliciesForRoot(HKEY root, const std::wstring &rootLabel, const std::wstring &prefix,
        bool domainJoined, std::vector<ScanTarget> &out)
{
    const std::wstring domTag = domainJoined ? L"wallpaper_policy_lock;domain=1" : L"wallpaper_policy_lock;domain=0";

    // 1. Policies\System (Wallpaper / NoDispBackgroundPage)
    std::wstring polSysSub = prefix.empty()
            ? std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System")
            : (prefix + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
    HKEY hPolSys = nullptr;
    if (RegOpenKeyExW(root, polSysSub.c_str(), 0, KEY_READ, &hPolSys) == ERROR_SUCCESS) {
        std::wstring wpVal;
        if (readRegStringValue(hPolSys, L"Wallpaper", wpVal) && !wpVal.empty()) {
            ScanTarget t;
            t.kind = TargetKind::DesktopShellHijack;
            t.displayName = "Wallpaper Policy Lock";
            t.commandLine = wpVal;
            t.extraLocation = rootLabel + L"\\" + polSysSub;
            t.extraValueName = L"Wallpaper";
            t.extraMeta = domTag;
            out.push_back(std::move(t));
        }
        DWORD type = 0, dwVal = 0, cb = sizeof(dwVal);
        if (RegQueryValueExW(hPolSys, L"NoDispBackgroundPage", nullptr, &type,
                    reinterpret_cast<LPBYTE>(&dwVal), &cb) == ERROR_SUCCESS
                && type == REG_DWORD && dwVal != 0) {
            ScanTarget t;
            t.kind = TargetKind::DesktopShellHijack;
            t.displayName = "Wallpaper Settings Disabled (NoDispBackgroundPage)";
            t.commandLine = std::to_wstring(dwVal);
            t.extraLocation = rootLabel + L"\\" + polSysSub;
            t.extraValueName = L"NoDispBackgroundPage";
            t.extraMeta = domTag;
            out.push_back(std::move(t));
        }
        RegCloseKey(hPolSys);
    }

    // 2. Policies\ActiveDesktop (NoChangingWallPaper)
    std::wstring polAdSub = prefix.empty()
            ? std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\ActiveDesktop")
            : (prefix + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\ActiveDesktop");
    HKEY hPolAd = nullptr;
    if (RegOpenKeyExW(root, polAdSub.c_str(), 0, KEY_READ, &hPolAd) == ERROR_SUCCESS) {
        DWORD type = 0, dwVal = 0, cb = sizeof(dwVal);
        if (RegQueryValueExW(hPolAd, L"NoChangingWallPaper", nullptr, &type,
                    reinterpret_cast<LPBYTE>(&dwVal), &cb) == ERROR_SUCCESS
                && type == REG_DWORD && dwVal != 0) {
            ScanTarget t;
            t.kind = TargetKind::DesktopShellHijack;
            t.displayName = "Wallpaper Change Locked (NoChangingWallPaper)";
            t.commandLine = std::to_wstring(dwVal);
            t.extraLocation = rootLabel + L"\\" + polAdSub;
            t.extraValueName = L"NoChangingWallPaper";
            t.extraMeta = domTag;
            out.push_back(std::move(t));
        }
        RegCloseKey(hPolAd);
    }
}

void enumDesktopShellHijacks(std::vector<ScanTarget> &out)
{
    const bool domainJoined = isDomainJoinedMachine();

    // Machine-wide desktop policies, context menus & NameSpace icons
    enumDesktopPoliciesForRoot(HKEY_LOCAL_MACHINE, L"HKLM", L"", domainJoined, out);
    enumDesktopContextMenuRoot(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Classes", L"", out);
    enumDesktopNamespaceKey(HKEY_LOCAL_MACHINE, L"HKLM",
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace", L"", out);

    auto auditUserDesktop = [&](HKEY root, const std::wstring &rootLabel, const std::wstring &sid) {
        enumDesktopPoliciesForRoot(root, rootLabel, sid, domainJoined, out);

        // Control Panel\Desktop (SCRNSAVE.EXE & Wallpaper)
        std::wstring cpDeskSub = sid.empty()
                ? std::wstring(L"Control Panel\\Desktop")
                : (sid + L"\\Control Panel\\Desktop");
        HKEY hDesk = nullptr;
        if (RegOpenKeyExW(root, cpDeskSub.c_str(), 0, KEY_READ, &hDesk) == ERROR_SUCCESS) {
            std::wstring scrVal;
            if (readRegStringValue(hDesk, L"SCRNSAVE.EXE", scrVal) && !scrVal.empty()) {
                ScanTarget t;
                t.kind = TargetKind::DesktopShellHijack;
                t.displayName = "Screensaver (SCRNSAVE.EXE)";
                t.commandLine = scrVal;
                t.filePath = normalizeNtDevicePath(extractExecutableFromCommandLine(scrVal));
                t.extraLocation = rootLabel + L"\\" + cpDeskSub;
                t.extraValueName = L"SCRNSAVE.EXE";
                t.extraMeta = L"screensaver_ad";
                out.push_back(std::move(t));
            }
            std::wstring wpVal;
            if (readRegStringValue(hDesk, L"Wallpaper", wpVal) && !wpVal.empty()) {
                ScanTarget t;
                t.kind = TargetKind::DesktopShellHijack;
                t.displayName = "Desktop Wallpaper";
                t.commandLine = wpVal;
                t.extraLocation = rootLabel + L"\\" + cpDeskSub;
                t.extraValueName = L"Wallpaper";
                t.extraMeta = L"wallpaper_path";
                out.push_back(std::move(t));
            }
            RegCloseKey(hDesk);
        }

        // Per-user Desktop NameSpace & DesktopBackground\shell
        std::wstring userNsSub = sid.empty()
                ? std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace")
                : (sid + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace");
        enumDesktopNamespaceKey(root, rootLabel, userNsSub, sid, out);

        std::wstring userClassesSub = sid.empty() ? std::wstring(L"Software\\Classes") : (sid + L"_Classes");
        enumDesktopContextMenuRoot(root, rootLabel, userClassesSub, sid, out);
    };

    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAny = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;
        foundAny = true;
        auditUserDesktop(HKEY_USERS, L"HKU", sid);
    }
    if (!foundAny) {
        auditUserDesktop(HKEY_CURRENT_USER, L"HKCU", L"");
    }
}

void enumUserChoiceHijacks(std::vector<ScanTarget> &out)
{
    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAny = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;
        foundAny = true;
        enumUserChoiceForSid(HKEY_USERS, L"HKU", sid, out);
    }
    if (!foundAny) {
        enumUserChoiceForSid(HKEY_CURRENT_USER, L"HKCU", L"", out);
    }
}

void enumAmsiRegistryAudit(std::vector<ScanTarget> &out)
{
    // 1. Collect all registered AMSI Provider CLSIDs (64-bit & WOW6432Node)
    std::vector<std::wstring> providerClsids;
    const wchar_t *provRoots[] = {
        L"SOFTWARE\\Microsoft\\AMSI\\Providers",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\AMSI\\Providers",
    };

    for (const wchar_t *provRoot : provRoots) {
        HKEY hProvs = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, provRoot, 0, KEY_READ, &hProvs) != ERROR_SUCCESS) {
            continue;
        }
        DWORD idx = 0;
        wchar_t clsidBuf[128];
        while (true) {
            DWORD cLen = 128;
            if (RegEnumKeyExW(hProvs, idx++, clsidBuf, &cLen, nullptr, nullptr, nullptr, nullptr)
                    != ERROR_SUCCESS) {
                break;
            }
            std::wstring clsid(clsidBuf, cLen);
            if (clsid.size() < 10 || clsid.front() != L'{') continue;
            providerClsids.push_back(clsid);

            // Resolve backing InprocServer32 DLL
            std::wstring dllRaw;
            const std::wstring clsidPaths[] = {
                L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32",
                L"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\" + clsid + L"\\InprocServer32",
            };
            for (const auto &cp : clsidPaths) {
                HKEY hInproc = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cp.c_str(), 0, KEY_READ, &hInproc) == ERROR_SUCCESS) {
                    bool got = readRegStringValue(hInproc, L"", dllRaw);
                    RegCloseKey(hInproc);
                    if (got && !dllRaw.empty()) break;
                }
            }

            ScanTarget t;
            t.kind = TargetKind::AmsiTamper;
            t.displayName = "AMSI Provider " + wideToUtf8(clsid);
            t.commandLine = dllRaw;
            t.filePath = dllRaw.empty() ? L"" : normalizeNtDevicePath(extractExecutableFromCommandLine(dllRaw));
            t.extraLocation = std::wstring(L"HKLM\\") + provRoot + L"\\" + clsid;
            t.extraValueName = L"InprocServer32";
            t.extraMeta = clsid;
            out.push_back(std::move(t));
        }
        RegCloseKey(hProvs);
    }

    // 2. Per-user AMSI checks: WSH AmsiEnable=0 bypass & per-user COM CLSID override of AMSI providers
    auto auditUserAmsi = [&](HKEY root, const std::wstring &rootLabel, const std::wstring &prefix) {
        std::wstring wshSub = prefix.empty()
                ? std::wstring(L"Software\\Microsoft\\Windows Script\\Settings")
                : (prefix + L"\\Software\\Microsoft\\Windows Script\\Settings");
        HKEY hWsh = nullptr;
        if (RegOpenKeyExW(root, wshSub.c_str(), 0, KEY_READ, &hWsh) == ERROR_SUCCESS) {
            DWORD type = 0, val = 1, cb = sizeof(val);
            if (RegQueryValueExW(hWsh, L"AmsiEnable", nullptr, &type,
                        reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS
                    && type == REG_DWORD && val == 0) {
                ScanTarget t;
                t.kind = TargetKind::AmsiTamper;
                t.displayName = "WSH AmsiEnable=0 (AMSI Disabled)";
                t.commandLine = L"0";
                t.extraLocation = rootLabel + L"\\" + wshSub;
                t.extraValueName = L"AmsiEnable";
                t.extraMeta = L"amsi_disabled";
                t.baselineValue = L"1";
                out.push_back(std::move(t));
            }
            RegCloseKey(hWsh);
        }

        for (const auto &clsid : providerClsids) {
            std::wstring ovSub = prefix.empty()
                    ? (L"Software\\Classes\\CLSID\\" + clsid + L"\\InprocServer32")
                    : (prefix + L"\\Software\\Classes\\CLSID\\" + clsid + L"\\InprocServer32");
            HKEY hOv = nullptr;
            if (RegOpenKeyExW(root, ovSub.c_str(), 0, KEY_READ, &hOv) == ERROR_SUCCESS) {
                std::wstring dllRaw;
                readRegStringValue(hOv, L"", dllRaw);
                RegCloseKey(hOv);

                ScanTarget t;
                t.kind = TargetKind::AmsiTamper;
                t.displayName = "AMSI COM Override " + wideToUtf8(clsid);
                t.commandLine = dllRaw;
                t.filePath = dllRaw.empty() ? L"" : normalizeNtDevicePath(extractExecutableFromCommandLine(dllRaw));
                t.extraLocation = rootLabel + L"\\" + ovSub;
                t.extraValueName = L"";
                t.extraMeta = L"per_user_clsid_override";
                out.push_back(std::move(t));
            }
        }
    };

    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAny = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;
        foundAny = true;
        auditUserAmsi(HKEY_USERS, L"HKU", sid);
    }
    if (!foundAny) {
        auditUserAmsi(HKEY_CURRENT_USER, L"HKCU", L"");
    }
}

void enumComHijacks(std::vector<ScanTarget> &out)
{
    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAny = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;
        foundAny = true;
        enumComHijacksForSid(HKEY_USERS, L"HKU", sid + L"\\Software\\Classes\\CLSID", out);
    }
    if (!foundAny) {
        enumComHijacksForSid(HKEY_CURRENT_USER, L"HKCU", L"Software\\Classes\\CLSID", out);
    }
}

void enumShortcutsInDir(const std::wstring &dirPath, int maxDepth, std::vector<ScanTarget> &out,
        bool includeUrlShortcuts = false)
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
        } else if (includeUrlShortcuts && ext == L".url") {
            UrlShortcutInfo urlInfo = inspectUrlShortcut(it->path().wstring());
            if (urlInfo.valid) {
                ScanTarget t;
                t.kind = TargetKind::DesktopShellHijack;
                t.displayName = wideToUtf8(it->path().filename().wstring());
                t.filePath = it->path().wstring();
                t.commandLine = urlInfo.url;
                t.extraLocation = t.filePath;
                t.extraValueName = urlInfo.iconFile;
                t.extraMeta = L"desktop_url_shortcut";
                out.push_back(std::move(t));
            }
        }
    }
}

void enumAllUsersRegRun(std::vector<ScanTarget> &out)
{
    // In LocalSystem (Session 0), HKEY_CURRENT_USER points to .DEFAULT rather than interactive users.
    // Enumerating HKEY_USERS\<UserSID> covers every logged-on user hive cleanly.
    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAnyUserSid = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (low == L".default" || low == L"s-1-5-18" || low == L"s-1-5-19" || low == L"s-1-5-20"
                || low.ends_with(L"_classes")) {
            continue;
        }
        if (!low.starts_with(L"s-1-5-21-")) {
            continue;
        }
        foundAnyUserSid = true;
        enumRegRunKey(HKEY_USERS, L"HKU",
                sid + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", out);
        enumRegRunKey(HKEY_USERS, L"HKU",
                sid + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", out);
    }

    if (!foundAnyUserSid) {
        enumRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", out);
        enumRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", out);
    }
}

void enumShortcuts(std::vector<ScanTarget> &out)
{
    // 1. All active interactive users' profile shortcuts (Session-0 safe via WTSQueryUserToken)
    for (const auto &u : enumerateActiveUserFolders()) {
        if (!u.desktop.empty()) enumShortcutsInDir(u.desktop, 1, out, true);
        if (!u.startup.empty()) enumShortcutsInDir(u.startup, 1, out, false);
        if (!u.startMenuPrograms.empty()) enumShortcutsInDir(u.startMenuPrograms, 2, out, false);
        if (!u.taskbarPinned.empty()) enumShortcutsInDir(u.taskbarPinned, 1, out, false);
    }

    // 2. Machine-wide public shortcuts
    auto scanKnown = [&](REFKNOWNFOLDERID id, int depth, bool includeUrl) {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
            std::wstring path(p);
            CoTaskMemFree(p);
            enumShortcutsInDir(path, depth, out, includeUrl);
        }
    };
    scanKnown(FOLDERID_PublicDesktop, 1, true);
    scanKnown(FOLDERID_CommonStartup, 1, false);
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
            || extLower == L".lnk" || extLower == L".url" || extLower == L".pln"
            || extLower == L".bat" || extLower == L".cmd" || extLower == L".ps1"
            || extLower == L".scr";
}

void enumKnownBackdoorAnchors(std::vector<ScanTarget> &out)
{
    std::error_code ec;

    // 1. Synaptics PE file-infector mother binary under C:\ProgramData\Synaptics\Synaptics.exe (Intel #2)
    std::wstring progData = expandEnvVars(L"%ProgramData%");
    if (progData.empty() || progData == L"%ProgramData%") progData = L"C:\\ProgramData";
    std::filesystem::path synExe = std::filesystem::path(progData) / L"Synaptics" / L"Synaptics.exe";
    if (std::filesystem::is_regular_file(synExe, ec)) {
        ScanTarget t;
        t.kind = TargetKind::File;
        t.displayName = "Synaptics.exe (ProgramData)";
        t.filePath = synExe.wstring();
        t.extraLocation = synExe.wstring();
        out.push_back(std::move(t));
    }

    // 2. Backdoor/Kantu registry anchor HKU\<SID>\Software\Microsoft\kantu (Intel #6)
    auto checkKantuKey = [&](HKEY root, const std::wstring &rootLabel, const std::wstring &sub) {
        HKEY hK = nullptr;
        if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, &hK) == ERROR_SUCCESS) {
            RegCloseKey(hK);
            ScanTarget t;
            t.kind = TargetKind::RegistryHijack;
            t.displayName = "Backdoor/Kantu Registry Anchor";
            t.extraLocation = rootLabel + L"\\" + sub;
            t.extraValueName = L"";
            t.extraMeta = L"kantu_registry_anchor";
            out.push_back(std::move(t));
        }
    };

    DWORD idx = 0;
    wchar_t sidBuf[256];
    bool foundAny = false;
    while (true) {
        DWORD sidLen = 256;
        if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring sid(sidBuf, sidLen);
        std::wstring low = toLowerWide(sid);
        if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;
        foundAny = true;
        checkKantuKey(HKEY_USERS, L"HKU", sid + L"\\Software\\Microsoft\\kantu");
    }
    if (!foundAny) {
        checkKantuKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\kantu");
    }

    // 3. Backdoor/Kantu drop directory %LocalAppData%\sord\ (begonia.jpg / ViewHelper.dll / zanbacng.jpg)
    for (const auto &u : enumerateActiveUserFolders()) {
        if (u.desktop.empty()) continue;
        std::filesystem::path userProfile = std::filesystem::path(u.desktop).parent_path();
        std::filesystem::path sordDir = userProfile / L"AppData" / L"Local" / L"sord";
        if (std::filesystem::is_directory(sordDir, ec)) {
            for (auto it = std::filesystem::directory_iterator(sordDir, ec);
                    it != std::filesystem::directory_iterator(); it.increment(ec)) {
                if (ec || !it->is_regular_file(ec)) continue;
                ScanTarget t;
                t.kind = TargetKind::File;
                t.displayName = wideToUtf8(it->path().filename().wstring());
                t.filePath = it->path().wstring();
                t.extraLocation = t.filePath;
                out.push_back(std::move(t));
            }
        }
    }
}

} // namespace

std::vector<ScanTarget> enumerateLoadedKernelDrivers()
{
    std::vector<ScanTarget> out;
    std::unordered_set<std::wstring> seen;

    DWORD needed = 0;
    if (EnumDeviceDrivers(nullptr, 0, &needed) && needed > 0) {
        std::vector<LPVOID> drivers(needed / sizeof(LPVOID) + 16);
        if (EnumDeviceDrivers(drivers.data(), static_cast<DWORD>(drivers.size() * sizeof(LPVOID)), &needed)) {
            const size_t count = needed / sizeof(LPVOID);
            for (size_t i = 0; i < count; ++i) {
                if (!drivers[i]) continue;
                wchar_t pathBuf[MAX_PATH * 2] = {};
                if (GetDeviceDriverFileNameW(drivers[i], pathBuf, MAX_PATH * 2) == 0) {
                    continue;
                }
                std::wstring raw(pathBuf);
                std::wstring resolved = resolveKernelDriverPath(raw, L"", 1);
                std::wstring low = toLowerWide(resolved);
                if (resolved.empty() || !seen.insert(low).second) continue;

                std::filesystem::path fp(resolved);
                ScanTarget t;
                t.kind = TargetKind::KernelDriver;
                t.displayName = wideToUtf8(fp.filename().wstring());
                t.filePath = resolved;
                t.commandLine = raw;
                t.extraLocation = fp.stem().wstring();
                t.extraValueName = L"ImagePath";
                t.serviceType = 1;
                out.push_back(std::move(t));
            }
        }
    }

    // Fallback for non-elevated Medium-IL processes on Win11 24H2+ where EnumDeviceDrivers is restricted:
    // EnumServicesStatusExW(SERVICE_DRIVER, SERVICE_ACTIVE) returns all currently loaded kernel drivers.
    if (out.empty()) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm) {
            DWORD bytesNeeded = 0, returned = 0, resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                    nullptr, 0, &bytesNeeded, &returned, &resume, nullptr);
            if (bytesNeeded > 0) {
                std::vector<BYTE> buf(bytesNeeded);
                if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                            buf.data(), bytesNeeded, &bytesNeeded, &returned, &resume, nullptr)) {
                    auto *svcs = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW *>(buf.data());
                    for (DWORD i = 0; i < returned; ++i) {
                        std::wstring svcName = svcs[i].lpServiceName ? svcs[i].lpServiceName : L"";
                        std::wstring resolved = lookupServiceDriverBinary(svcName);
                        std::wstring low = toLowerWide(resolved);
                        if (resolved.empty() || !seen.insert(low).second) continue;

                        ScanTarget t;
                        t.kind = TargetKind::KernelDriver;
                        t.displayName = wideToUtf8(svcName);
                        t.filePath = resolved;
                        t.extraLocation = svcName;
                        t.extraValueName = L"ImagePath";
                        t.serviceType = svcs[i].ServiceStatusProcess.dwServiceType;
                        out.push_back(std::move(t));
                    }
                }
            }
            CloseServiceHandle(scm);
        }
    }
    return out;
}

std::vector<ScanTarget> enumerateMinifilterDrivers()
{
    std::vector<ScanTarget> out;
    HANDLE hFind = INVALID_HANDLE_VALUE;
    DWORD bytesReturned = 0;
    std::vector<BYTE> buffer(8192);

    HRESULT hr = FilterFindFirst(FilterAggregateStandardInformation,
            buffer.data(), static_cast<DWORD>(buffer.size()), &bytesReturned, &hFind);
    if (hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && bytesReturned > buffer.size()) {
        buffer.resize(bytesReturned + 1024);
        hr = FilterFindFirst(FilterAggregateStandardInformation,
                buffer.data(), static_cast<DWORD>(buffer.size()), &bytesReturned, &hFind);
    }

    if (SUCCEEDED(hr) && hFind != INVALID_HANDLE_VALUE) {
        auto parseBatch = [&](const std::vector<BYTE> &buf) {
            const BYTE *ptr = buf.data();
            while (true) {
                const auto *info = reinterpret_cast<const FILTER_AGGREGATE_STANDARD_INFORMATION *>(ptr);
                std::wstring filterName;
                std::wstring altitude;

                if (info->Flags & FLTFL_ASI_IS_MINIFILTER) {
                    if (info->Type.MiniFilter.FilterNameLength > 0) {
                        const auto *namePtr = reinterpret_cast<const wchar_t *>(
                                ptr + info->Type.MiniFilter.FilterNameBufferOffset);
                        filterName.assign(namePtr, info->Type.MiniFilter.FilterNameLength / sizeof(wchar_t));
                    }
                    if (info->Type.MiniFilter.FilterAltitudeLength > 0) {
                        const auto *altPtr = reinterpret_cast<const wchar_t *>(
                                ptr + info->Type.MiniFilter.FilterAltitudeBufferOffset);
                        altitude.assign(altPtr, info->Type.MiniFilter.FilterAltitudeLength / sizeof(wchar_t));
                    }
                } else if (info->Flags & FLTFL_ASI_IS_LEGACYFILTER) {
                    if (info->Type.LegacyFilter.FilterNameLength > 0) {
                        const auto *namePtr = reinterpret_cast<const wchar_t *>(
                                ptr + info->Type.LegacyFilter.FilterNameBufferOffset);
                        filterName.assign(namePtr, info->Type.LegacyFilter.FilterNameLength / sizeof(wchar_t));
                    }
                }

                if (!filterName.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::MinifilterDriver;
                    t.displayName = wideToUtf8(filterName)
                            + (altitude.empty() ? "" : (" [Alt " + wideToUtf8(altitude) + "]"));
                    t.filePath = lookupServiceDriverBinary(filterName);
                    t.extraLocation = filterName;
                    t.extraValueName = L"ImagePath";
                    t.extraMeta = altitude;
                    t.serviceType = 2;
                    out.push_back(std::move(t));
                }

                if (info->NextEntryOffset == 0) break;
                ptr += info->NextEntryOffset;
            }
        };

        do {
            parseBatch(buffer);
            hr = FilterFindNext(hFind, FilterAggregateStandardInformation,
                    buffer.data(), static_cast<DWORD>(buffer.size()), &bytesReturned);
            if (hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && bytesReturned > buffer.size()) {
                buffer.resize(bytesReturned + 1024);
                hr = FilterFindNext(hFind, FilterAggregateStandardInformation,
                        buffer.data(), static_cast<DWORD>(buffer.size()), &bytesReturned);
            }
        } while (SUCCEEDED(hr));

        FilterFindClose(hFind);
        return out;
    }

    // Fallback when FilterFindFirst returns E_ACCESSDENIED (non-elevated CLI/test):
    // Enumerate registered Minifilters via Services\<Name>\Instances + Altitude.
    HKEY hServices = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hServices)
            == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t nameBuf[256];
        while (true) {
            DWORD nameLen = 256;
            if (RegEnumKeyExW(hServices, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr)
                    != ERROR_SUCCESS) {
                break;
            }
            std::wstring svcName(nameBuf, nameLen);
            std::wstring instPath = svcName + L"\\Instances";
            HKEY hInst = nullptr;
            if (RegOpenKeyExW(hServices, instPath.c_str(), 0, KEY_READ, &hInst) == ERROR_SUCCESS) {
                std::wstring defInst;
                std::wstring altitude;
                if (readRegStringValue(hInst, L"DefaultInstance", defInst)) {
                    HKEY hSub = nullptr;
                    if (RegOpenKeyExW(hInst, defInst.c_str(), 0, KEY_READ, &hSub) == ERROR_SUCCESS) {
                        readRegStringValue(hSub, L"Altitude", altitude);
                        RegCloseKey(hSub);
                    }
                }
                RegCloseKey(hInst);

                ScanTarget t;
                t.kind = TargetKind::MinifilterDriver;
                t.displayName = wideToUtf8(svcName)
                        + (altitude.empty() ? "" : (" [Alt " + wideToUtf8(altitude) + "]"));
                t.filePath = lookupServiceDriverBinary(svcName);
                t.extraLocation = svcName;
                t.extraValueName = L"ImagePath";
                t.extraMeta = altitude;
                t.serviceType = 2;
                out.push_back(std::move(t));
            }
        }
        RegCloseKey(hServices);
    }
    return out;
}

std::vector<ScanTarget> enumerateQuickPupTargets()
{
    std::vector<ScanTarget> targets;
    targets.reserve(512);

    enumAllUsersRegRun(targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", targets);
    enumRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", targets);
    enumIfeo(targets);
    enumScheduledTasks(targets);
    enumServicesAndDriversDeep(targets);
    for (auto &mf : enumerateMinifilterDrivers()) {
        targets.push_back(std::move(mf));
    }
    enumClassFilters(targets);
    enumDeepRegistryHijacks(targets);
    enumComHijacks(targets);
    enumUserChoiceHijacks(targets);
    enumDesktopShellHijacks(targets);
    enumKnownBackdoorAnchors(targets);
    enumAmsiRegistryAudit(targets);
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
        if (ext == L".url") {
            UrlShortcutInfo urlInfo = inspectUrlShortcut(root.wstring());
            if (urlInfo.valid) {
                ScanTarget t;
                t.kind = TargetKind::DesktopShellHijack;
                t.displayName = wideToUtf8(root.filename().wstring());
                t.filePath = root.wstring();
                t.commandLine = urlInfo.url;
                t.extraLocation = t.filePath;
                t.extraValueName = urlInfo.iconFile;
                t.extraMeta = L"desktop_url_shortcut";
                out.push_back(std::move(t));
            }
            return out;
        }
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

        if (ext == L".url") {
            UrlShortcutInfo urlInfo = inspectUrlShortcut(it->path().wstring());
            if (urlInfo.valid) {
                ScanTarget t;
                t.kind = TargetKind::DesktopShellHijack;
                t.displayName = wideToUtf8(it->path().filename().wstring());
                t.filePath = it->path().wstring();
                t.commandLine = urlInfo.url;
                t.extraLocation = t.filePath;
                t.extraValueName = urlInfo.iconFile;
                t.extraMeta = L"desktop_url_shortcut";
                out.push_back(std::move(t));
            }
            continue;
        }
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
