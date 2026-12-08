#include "core/remediation/cleaner.h"
#include "common/logger.h"
#include "common/paths.h"
#include "core/inspect/codesign.h"
#include "core/inspect/lnk_parser.h"
#include "core/inspect/pe_rcdata.h"

#include <windows.h>
#include <aclapi.h>
#include <comdef.h>
#include <fltuser.h>
#include <psapi.h>
#include <sddl.h>
#include <taskschd.h>
#include <tlhelp32.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace zeropup {

namespace {

using NtSuspendProcessFn = LONG(NTAPI *)(HANDLE ProcessHandle);

// Hard-coded immutable OS class filter allowlist (BSOD protection: NEVER remove these!)
const std::vector<std::string> &immutableProtectedFiltersLower()
{
    static const std::vector<std::string> kProtected = {
        "partmgr", "volsnap", "fvevol", "iorate", "rdyboost", "hwpolicy",
        "kbdclass", "mouclass", "disk", "fltmgr", "ehstortcgdrv", "storahci",
        "stornvme", "classpnp", "usbccgp", "usbhub", "usbhub3", "ndis",
        "vmkbd", "vmmouse", "i8042prt"
    };
    return kProtected;
}

// Hard-coded immutable OS Minifilter allowlist (NEVER call FilterUnload on these!)
const std::vector<std::string> &immutableProtectedMinifiltersLower()
{
    static const std::vector<std::string> kProtected = {
        "wdfilter", "fileinfo", "wof", "bindflt", "wcifs", "cldflt", "storqosflt",
        "luafv", "npsvctrig", "filecrypt", "ucpd", "fltmgr", "bam", "dam",
        "bfs", "cimfs", "mssecflt", "projfs", "dedup", "unionfs", "wcifs"
    };
    return kProtected;
}

bool isGenuineNativeMicrosoftOsSigner(const SignatureInfo &sig)
{
    if (!sig.isValid || sig.isWhqlThirdParty) {
        return false;
    }
    const std::string signerLow = toLowerAscii(sig.signerName);
    if (signerLow.find("hardware compatibility publisher") != std::string::npos
            || signerLow.find("third party") != std::string::npos) {
        return false;
    }
    return signerLow.find("microsoft windows") != std::string::npos
            || signerLow.find("microsoft corporation") != std::string::npos;
}

bool readServiceStartDword(const std::wstring &serviceName, bool &outKeyPresent, uint32_t &outStart)
{
    outKeyPresent = false;
    outStart = 0xFFFFFFFFu;
    if (serviceName.empty()) return false;
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return true; // Key absent (deleted)
    }
    outKeyPresent = true;
    DWORD type = 0;
    DWORD val = 0;
    DWORD cb = sizeof(val);
    bool ok = (RegQueryValueExW(hKey, L"Start", nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb)
                       == ERROR_SUCCESS
            && type == REG_DWORD);
    RegCloseKey(hKey);
    if (ok) {
        outStart = static_cast<uint32_t>(val);
    }
    return ok;
}

static constexpr const wchar_t *kWatchedClassGuids[] = {
    L"{4d36e967-e325-11ce-bfc1-08002be10318}",
    L"{71a27cdd-812a-11d0-bec7-08002be2092f}",
    L"{4d36e96b-e325-11ce-bfc1-08002be10318}",
    L"{4d36e96f-e325-11ce-bfc1-08002be10318}",
    L"{4d36e972-e325-11ce-bfc1-08002be10318}",
    L"{36fc9e60-c465-11cf-8056-444553540000}",
};

bool enablePrivilege(const wchar_t *privName)
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privName, &luid)) {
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

void enableTier1TakeoverPrivileges()
{
    enablePrivilege(SE_DEBUG_NAME);
    enablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    enablePrivilege(SE_RESTORE_NAME);
    enablePrivilege(SE_BACKUP_NAME);
}

bool isDedicatedPupFolder(const std::wstring &dirPath)
{
    std::wstring low = toLowerWide(normalizePath(dirPath));
    if (low.size() < 6) return false;
    // Never group-kill shared/system/user root directories
    static constexpr const wchar_t *kSharedRoots[] = {
        L"\\windows", L"\\system32", L"\\syswow64", L"\\downloads", L"\\desktop",
        L"\\temp", L"\\program files", L"\\program files (x86)", L"\\programdata",
        L"\\common files", L"\\zeropup"
    };
    for (const wchar_t *r : kSharedRoots) {
        if (low.ends_with(r) || low.find(L"\\windows\\") != std::wstring::npos) {
            return false;
        }
    }
    return true;
}

// Tier 1: Freeze entire related PUP process group first (via NtSuspendProcess) to defeat
// dual-process cross-respawn watchdogs, then batch-terminate every suspended process.
int freezeAndTerminateProcessGroup(const std::wstring &targetPath, uint32_t targetPid)
{
    enablePrivilege(SE_DEBUG_NAME);
    const std::wstring normTarget = toLowerWide(normalizePath(targetPath));
    std::wstring parentDirLower;
    if (!normTarget.empty()) {
        std::filesystem::path p(normTarget);
        if (p.has_parent_path()) {
            std::wstring par = p.parent_path().wstring();
            if (isDedicatedPupFolder(par)) {
                parentDirLower = toLowerWide(par) + L"\\";
            }
        }
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }

    std::vector<DWORD> matchedPids;
    PROCESSENTRY32W pe {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == GetCurrentProcessId()) {
                continue;
            }
            bool match = (targetPid != 0 && pe.th32ProcessID == targetPid);
            if (!match && (!normTarget.empty() || !parentDirLower.empty())) {
                HANDLE hQuery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hQuery) {
                    wchar_t buf[MAX_PATH * 2] = {};
                    DWORD sz = MAX_PATH * 2;
                    if (QueryFullProcessImageNameW(hQuery, 0, buf, &sz)) {
                        std::wstring imgLow = toLowerWide(normalizePath(buf));
                        if (!normTarget.empty() && imgLow == normTarget) {
                            match = true;
                        } else if (!parentDirLower.empty() && imgLow.starts_with(parentDirLower)) {
                            match = true;
                        }
                    }
                    CloseHandle(hQuery);
                }
            }
            if (match) {
                matchedPids.push_back(pe.th32ProcessID);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (matchedPids.empty()) return 0;

    // Phase 1: Suspend ALL matched processes first so watchdogs cannot respawn siblings
    auto fnSuspend = reinterpret_cast<NtSuspendProcessFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess"));
    if (fnSuspend) {
        for (DWORD pid : matchedPids) {
            HANDLE hSusp = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
            if (hSusp) {
                fnSuspend(hSusp);
                CloseHandle(hSusp);
            }
        }
    }

    // Phase 2: Batch terminate all frozen processes
    int killed = 0;
    for (DWORD pid : matchedPids) {
        HANDLE hTerm = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        if (hTerm) {
            if (TerminateProcess(hTerm, 1)) {
                WaitForSingleObject(hTerm, 1500);
                ++killed;
            }
            CloseHandle(hTerm);
        }
    }
    return killed;
}

bool parseRegistryLoc(const std::wstring &location, HKEY &outRoot, std::wstring &outSubKey)
{
    if (location.starts_with(L"HKCU\\")) {
        outRoot = HKEY_CURRENT_USER;
        outSubKey = location.substr(5);
        return true;
    }
    if (location.starts_with(L"HKLM\\")) {
        outRoot = HKEY_LOCAL_MACHINE;
        outSubKey = location.substr(5);
        return true;
    }
    if (location.starts_with(L"HKU\\")) {
        outRoot = HKEY_USERS;
        outSubKey = location.substr(4);
        return true;
    }
    return false;
}

// Tier 1: Open a registry key; if ACL-locked by a PUP, take ownership to Administrators & unlock DACL.
HKEY openRegKeyWithTakeover(HKEY root, const std::wstring &subKey, REGSAM desiredAccess)
{
    HKEY hKey = nullptr;
    LONG rc = RegOpenKeyExW(root, subKey.c_str(), 0, desiredAccess, &hKey);
    if (rc == ERROR_SUCCESS) {
        return hKey;
    }
    if (rc != ERROR_ACCESS_DENIED) {
        return nullptr;
    }

    enableTier1TakeoverPrivileges();
    HKEY hOwner = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, WRITE_OWNER, &hOwner) == ERROR_SUCCESS) {
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID adminSid = nullptr;
        if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                    DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
            SECURITY_DESCRIPTOR sd {};
            if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)
                    && SetSecurityDescriptorOwner(&sd, adminSid, FALSE)) {
                RegSetKeySecurity(hOwner, OWNER_SECURITY_INFORMATION, &sd);
            }
            FreeSid(adminSid);
        }
        RegCloseKey(hOwner);
    }

    HKEY hDac = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, WRITE_DAC, &hDac) == ERROR_SUCCESS) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
            RegSetKeySecurity(hDac, DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
        RegCloseKey(hDac);
    }

    if (RegOpenKeyExW(root, subKey.c_str(), 0, desiredAccess, &hKey) == ERROR_SUCCESS) {
        return hKey;
    }
    return nullptr;
}

bool unlockFileOwnershipForQuarantine(const std::wstring &filePath)
{
    enableTier1TakeoverPrivileges();
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
        return false;
    }
    std::wstring mutablePath = filePath;
    SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION, adminSid, nullptr, nullptr, nullptr);
    FreeSid(adminSid);

    PSECURITY_DESCRIPTOR sd = nullptr;
    bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        PACL dacl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present) {
            ok = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
                         DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                         nullptr, nullptr, dacl, nullptr)
                    == ERROR_SUCCESS;
        }
        LocalFree(sd);
    }
    SetFileAttributesW(filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
    return ok;
}

bool readRegString(HKEY hKey, const wchar_t *valName, std::wstring &out, DWORD &outType)
{
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valName, nullptr, &outType, nullptr, &cb) != ERROR_SUCCESS
            || (outType != REG_SZ && outType != REG_EXPAND_SZ) || cb == 0) {
        return false;
    }
    std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(hKey, valName, nullptr, &outType, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return false;
    }
    buf.resize(cb / sizeof(wchar_t));
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    out = std::move(buf);
    return true;
}

std::vector<std::wstring> readRegMultiSz(HKEY hKey, const wchar_t *valName)
{
    std::vector<std::wstring> out;
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valName, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_MULTI_SZ && type != REG_SZ) || cb < sizeof(wchar_t)) {
        return out;
    }
    std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
    if (RegQueryValueExW(hKey, valName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return out;
    }
    const wchar_t *p = buf.data();
    while (*p != L'\0') {
        std::wstring s(p);
        if (!s.empty()) out.push_back(s);
        p += s.size() + 1;
    }
    return out;
}

std::wstring joinWithNewline(const std::vector<std::wstring> &items)
{
    std::wstring out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += L"\n";
        out += items[i];
    }
    return out;
}

bool removeRegistryRunValue(const std::wstring &location, const std::wstring &valueName)
{
    HKEY root = nullptr;
    std::wstring subKey;
    if (!parseRegistryLoc(location, root, subKey)) {
        return false;
    }
    HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_SET_VALUE);
    if (!hKey) return false;
    LONG rc = RegDeleteValueW(hKey, valueName.c_str());
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

bool removeIfeoDebugger(const std::wstring &subKeyPath)
{
    HKEY hKey = openRegKeyWithTakeover(HKEY_LOCAL_MACHINE, subKeyPath, KEY_SET_VALUE);
    if (!hKey) return false;
    LONG rc = RegDeleteValueW(hKey, L"Debugger");
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

struct ServiceRemovalResult {
    bool existed = false;
    bool disabledOk = false;
    bool deletedOk = false;
};

// Tier 1: Stop, disable (Start=4), and delete service/driver — taking Service ownership if ACL-locked.
ServiceRemovalResult takeServiceOwnershipAndDisableDelete(const std::wstring &serviceName)
{
    ServiceRemovalResult res;
    if (serviceName.empty()) return res;

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return res;

    SC_HANDLE svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE);
    if (!svc && GetLastError() == ERROR_ACCESS_DENIED) {
        enableTier1TakeoverPrivileges();
        SC_HANDLE svcOwn = OpenServiceW(scm, serviceName.c_str(), WRITE_OWNER);
        if (svcOwn) {
            SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
            PSID adminSid = nullptr;
            if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
                SECURITY_DESCRIPTOR sd {};
                if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)
                        && SetSecurityDescriptorOwner(&sd, adminSid, FALSE)) {
                    SetServiceObjectSecurity(svcOwn, OWNER_SECURITY_INFORMATION, &sd);
                }
                FreeSid(adminSid);
            }
            CloseServiceHandle(svcOwn);
        }
        SC_HANDLE svcDac = OpenServiceW(scm, serviceName.c_str(), WRITE_DAC);
        if (svcDac) {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
                SetServiceObjectSecurity(svcDac, DACL_SECURITY_INFORMATION, sd);
                LocalFree(sd);
            }
            CloseServiceHandle(svcDac);
        }
        svc = OpenServiceW(scm, serviceName.c_str(), SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE);
    }

    if (!svc) {
        CloseServiceHandle(scm);
        return res;
    }

    res.existed = true;
    SERVICE_STATUS st {};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    res.disabledOk = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
                             nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr)
            != FALSE;
    res.deletedOk = DeleteService(svc) != FALSE;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    // Fallback direct registry Start=4 if SCM ChangeServiceConfigW failed on a broken driver entry
    if (!res.disabledOk) {
        std::wstring svcReg = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
        if (HKEY hKey = openRegKeyWithTakeover(HKEY_LOCAL_MACHINE, svcReg, KEY_SET_VALUE)) {
            DWORD disabledVal = SERVICE_DISABLED;
            res.disabledOk = RegSetValueExW(hKey, L"Start", 0, REG_DWORD,
                                     reinterpret_cast<const BYTE *>(&disabledVal), sizeof(DWORD))
                    == ERROR_SUCCESS;
            RegCloseKey(hKey);
        }
    }
    return res;
}

bool removeFilterFromClassKey(const std::wstring &classKeyLoc, const std::wstring &valName,
        const std::wstring &filterName, QuarantineVault &vault, const DetectionHit &hit)
{
    HKEY root = nullptr;
    std::wstring subKey;
    if (!parseRegistryLoc(classKeyLoc, root, subKey)) {
        return false;
    }
    HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE);
    if (!hKey) return false;

    auto current = readRegMultiSz(hKey, valName.c_str());
    std::vector<std::wstring> remaining;
    if (!Cleaner::spliceMultiSzFilter(current, filterName, immutableProtectedFiltersLower(), remaining)) {
        RegCloseKey(hKey);
        return false;
    }

    vault.recordRegistryBackup(hit, classKeyLoc, valName, REG_MULTI_SZ, joinWithNewline(current));

    auto buf = Cleaner::buildMultiSzBuffer(remaining);
    LONG rc = RegSetValueExW(hKey, valName.c_str(), 0, REG_MULTI_SZ,
            reinterpret_cast<const BYTE *>(buf.data()),
            static_cast<DWORD>(buf.size() * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

int scrubFilterFromAllWatchedClasses(
        const std::wstring &filterName, QuarantineVault &vault, const DetectionHit &hit)
{
    if (filterName.empty()) return 0;
    int removed = 0;
    for (const wchar_t *guid : kWatchedClassGuids) {
        std::wstring loc = std::wstring(L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class\\") + guid;
        for (const wchar_t *v : { L"UpperFilters", L"LowerFilters" }) {
            if (removeFilterFromClassKey(loc, v, filterName, vault, hit)) {
                ++removed;
            }
        }
    }
    return removed;
}

void appendPendingOpsFromValue(HKEY root, const wchar_t *subKey, const wchar_t *valName,
        std::vector<std::wstring> &ops)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS
            && type == REG_MULTI_SZ && cb >= sizeof(wchar_t)) {
        std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
        if (RegQueryValueExW(hKey, valName, nullptr, &type,
                    reinterpret_cast<LPBYTE>(buf.data()), &cb)
                == ERROR_SUCCESS) {
            // Preserve empty strings (dst == "" denotes deletion in PendingFileRenameOperations pairs!)
            const size_t totalChars = cb / sizeof(wchar_t);
            size_t pos = 0;
            while (pos < totalChars) {
                if (buf[pos] == L'\0' && (pos + 1 >= totalChars || buf[pos + 1] == L'\0')) {
                    break;
                }
                std::wstring item(&buf[pos]);
                ops.push_back(item);
                pos += item.size() + 1;
            }
        }
    }
    RegCloseKey(hKey);
}

std::vector<std::wstring> readPendingFileRenameOps()
{
    std::vector<std::wstring> ops;
    // Standard ControlSet Session Manager queues (both primary and secondary)
    appendPendingOpsFromValue(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
            L"PendingFileRenameOperations", ops);
    appendPendingOpsFromValue(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
            L"PendingFileRenameOperations2", ops);
    // Win10/11 State Separation read compatibility (if OSDATA hive is mounted)
    appendPendingOpsFromValue(HKEY_LOCAL_MACHINE,
            L"OSDATA\\Session Manager",
            L"PendingFileRenameOperations", ops);
    return ops;
}

bool scheduleBootTimeDelete(const std::wstring &win32Path, std::string &outError)
{
    bool dummyTampered = false;
    return Cleaner::scheduleBootDeleteAndVerify(win32Path, dummyTampered, outError);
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

bool Cleaner::spliceMultiSzFilter(const std::vector<std::wstring> &existing,
        const std::wstring &targetFilter,
        const std::vector<std::string> &protectedFiltersLower,
        std::vector<std::wstring> &outRemaining)
{
    outRemaining = existing;
    std::string targetLow = toLowerAscii(wideToUtf8(targetFilter));
    if (targetLow.empty()) return false;

    // Hard BSOD protection: refuse to remove any protected native Windows filter
    for (const auto &prot : protectedFiltersLower) {
        if (targetLow == prot) {
            return false;
        }
    }

    std::vector<std::wstring> next;
    next.reserve(existing.size());
    bool removedAny = false;
    for (const auto &item : existing) {
        if (toLowerAscii(wideToUtf8(item)) == targetLow) {
            removedAny = true;
        } else {
            next.push_back(item);
        }
    }
    if (removedAny) {
        outRemaining = std::move(next);
    }
    return removedAny;
}

std::vector<wchar_t> Cleaner::buildMultiSzBuffer(const std::vector<std::wstring> &items)
{
    std::vector<wchar_t> buf;
    for (const auto &s : items) {
        if (s.empty()) continue;
        buf.insert(buf.end(), s.begin(), s.end());
        buf.push_back(L'\0');
    }
    if (buf.empty()) {
        buf.push_back(L'\0');
    }
    buf.push_back(L'\0'); // Guaranteed \0\0 termination
    return buf;
}

bool Cleaner::isPathAlreadyQueuedForBootDelete(
        const std::vector<std::wstring> &pendingOps, const std::wstring &win32Path)
{
    std::wstring normTarget = toLowerWide(normalizeNtDevicePath(win32Path));
    if (normTarget.empty()) return false;
    for (size_t i = 0; i + 1 < pendingOps.size(); i += 2) {
        if (pendingOps[i + 1].empty()) {
            std::wstring srcNorm = toLowerWide(normalizeNtDevicePath(pendingOps[i]));
            if (srcNorm == normTarget) {
                return true;
            }
        }
    }
    return false;
}

bool Cleaner::canSafelyScheduleBootDelete(const std::wstring &win32Path, std::string &outReason)
{
    std::wstring norm = normalizeNtDevicePath(win32Path);
    if (norm.size() < 4 || norm[1] != L':' || norm[2] != L'\\') {
        outReason = "Refused boot-time delete: path is not a local Win32 drive path";
        return false;
    }
    std::wstring rootDrive = norm.substr(0, 3);
    if (GetDriveTypeW(rootDrive.c_str()) != DRIVE_FIXED) {
        outReason = "Refused boot-time delete: target is not on a local fixed drive";
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(norm, ec)) {
        outReason = "Target file does not exist on disk";
        return false;
    }

    // Hard safety guardrail: NEVER schedule boot deletion of a genuine native Microsoft OS binary!
    // v1.1.6: Uses isGenuineNativeMicrosoftOsSigner() so third-party WHQL-wrapped PUP drivers
    // (e.g. Microsoft Windows Hardware Compatibility Publisher on ttmtor.sys) are NOT mistakenly
    // shielded as native OS binaries.
    auto sig = inspectCodeSignature(norm);
    if (isGenuineNativeMicrosoftOsSigner(sig)) {
        outReason = "Refused boot-time delete: target is a validly signed native Microsoft OS binary";
        return false;
    }
    return true;
}

bool Cleaner::canSafelyUnloadMinifilter(
        const std::wstring &filterName, const std::wstring &binaryPath, std::string &outReason)
{
    const std::string low = toLowerAscii(wideToUtf8(filterName));
    if (low.empty()) {
        outReason = "Empty minifilter name";
        return false;
    }
    for (const auto &prot : immutableProtectedMinifiltersLower()) {
        if (low == prot) {
            outReason = "Refused FilterUnload: '" + low + "' is a protected native Windows minifilter";
            return false;
        }
    }
    if (!binaryPath.empty()) {
        std::error_code ec;
        std::wstring norm = normalizeNtDevicePath(binaryPath);
        if (std::filesystem::is_regular_file(norm, ec)) {
            auto sig = inspectCodeSignature(norm);
            if (isGenuineNativeMicrosoftOsSigner(sig)) {
                outReason = "Refused FilterUnload: backing binary is validly signed by native Microsoft OS";
                return false;
            }
        }
    }
    return true;
}

bool Cleaner::tryUnloadMinifilter(
        const std::wstring &filterName, const std::wstring &binaryPath, std::string &outDetail)
{
    std::string guardErr;
    if (!canSafelyUnloadMinifilter(filterName, binaryPath, guardErr)) {
        outDetail = guardErr;
        return false;
    }
    enablePrivilege(SE_LOAD_DRIVER_NAME);
    const HRESULT hr = FilterUnload(filterName.c_str());
    if (SUCCEEDED(hr)) {
        outDetail = "FilterUnload('" + wideToUtf8(filterName) + "') succeeded";
        logInfo("Cleaner", outDetail);
        return true;
    }
    char hexBuf[32] = {};
    snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(hr));
    outDetail = "FilterUnload('" + wideToUtf8(filterName) + "') declined (" + std::string(hexBuf) + ")";
    return false;
}

PostWriteCheckResult Cleaner::evaluatePostWriteVerification(
        bool serviceExpectedDisabled,
        bool serviceKeyPresent,
        uint32_t readbackStartValue,
        bool bootDeleteScheduled,
        bool pathPresentInReadbackQueue)
{
    PostWriteCheckResult out;
    if (serviceExpectedDisabled && serviceKeyPresent && readbackStartValue != SERVICE_DISABLED) {
        out.ring0ResistanceDetected = true;
        out.reason = "Driver startup value (Start=4) was reverted or blocked by active Ring-0 filter (readback Start="
                + std::to_string(readbackStartValue) + ")";
        return out;
    }
    if (bootDeleteScheduled && !pathPresentInReadbackQueue) {
        out.ring0ResistanceDetected = true;
        out.reason = "PendingFileRenameOperations boot-delete entry was stripped immediately after write (active Ring-0 tamper)";
        return out;
    }
    return out;
}

std::vector<std::wstring> Cleaner::readAllPendingFileRenameOps()
{
    return readPendingFileRenameOps();
}

bool Cleaner::ensureServiceDisabledAndVerify(
        const std::wstring &serviceName, bool &outRing0Tampered, std::string &outReason)
{
    outRing0Tampered = false;
    outReason.clear();
    if (serviceName.empty()) return true;

    auto sr = takeServiceOwnershipAndDisableDelete(serviceName);
    if (!sr.existed) {
        return true;
    }

    // Wait briefly then read back Start value to detect instant CmRegisterCallback revert
    Sleep(80);
    bool keyPresent = false;
    uint32_t readbackStart = 0xFFFFFFFFu;
    readServiceStartDword(serviceName, keyPresent, readbackStart);
    auto check = evaluatePostWriteVerification(true, keyPresent, readbackStart, false, true);
    if (check.ring0ResistanceDetected) {
        outRing0Tampered = true;
        outReason = check.reason;
        logWarn("Cleaner", "Post-write Start=4 verification detected Ring-0 resistance on '"
                        + wideToUtf8(serviceName) + "': " + check.reason);
        return false;
    }
    return sr.disabledOk || !keyPresent;
}

bool Cleaner::scheduleBootDeleteAndVerify(
        const std::wstring &win32Path, bool &outRing0Tampered, std::string &outError)
{
    outRing0Tampered = false;
    outError.clear();
    if (!Cleaner::canSafelyScheduleBootDelete(win32Path, outError)) {
        return false;
    }
    auto pendingBefore = readPendingFileRenameOps();
    if (!Cleaner::isPathAlreadyQueuedForBootDelete(pendingBefore, win32Path)) {
        if (!MoveFileExW(win32Path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            outError = "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) failed (error "
                    + std::to_string(GetLastError()) + ")";
            return false;
        }
    }

    // Wait briefly then read back PendingFileRenameOperations to detect Ring-0 queue stripping!
    Sleep(80);
    auto pendingAfter = readPendingFileRenameOps();
    const bool presentAfter = Cleaner::isPathAlreadyQueuedForBootDelete(pendingAfter, win32Path);
    auto check = evaluatePostWriteVerification(false, false, SERVICE_DISABLED, true, presentAfter);
    if (check.ring0ResistanceDetected) {
        outRing0Tampered = true;
        outError = check.reason;
        logWarn("Cleaner", "Post-write PendingFileRenameOperations verification detected Ring-0 stripping for '"
                        + wideToUtf8(win32Path) + "'");
        return false;
    }
    return true;
}

size_t Cleaner::countPendingRebootCleanups()
{
    auto ops = readPendingFileRenameOps();
    size_t count = 0;
    for (size_t i = 0; i + 1 < ops.size(); i += 2) {
        if (!ops[i].empty() && ops[i + 1].empty()) {
            ++count;
        }
    }
    return count;
}

RemediationResult Cleaner::rollbackHijack(const DetectionHit &hit)
{
    RemediationResult res;
    res.hitId = hit.id;

    // 1. ClassFilterHijack rollback: remove injected rogue filter
    if (hit.targetKind == TargetKind::ClassFilterHijack) {
        if (removeFilterFromClassKey(hit.location, hit.valueName, hit.relatedService, m_vault, hit)) {
            res.success = true;
            res.summary = "Surgically removed rogue filter '" + wideToUtf8(hit.relatedService)
                    + "' from " + wideToUtf8(hit.valueName) + ".";
        } else {
            res.summary = "Could not remove class filter (protected OS filter or access denied).";
        }
        return res;
    }

    // 2. Service ImagePath / ServiceDll rollback
    if (hit.targetKind == TargetKind::KernelDriver || hit.targetKind == TargetKind::WindowsService
            || hit.targetKind == TargetKind::ServiceDllHijack) {
        std::wstring svcSub = L"SYSTEM\\CurrentControlSet\\Services\\" + hit.location;
        if (hit.targetKind == TargetKind::ServiceDllHijack) {
            svcSub += L"\\Parameters";
        }
        std::wstring fullLoc = L"HKLM\\" + svcSub;
        HKEY hKey = openRegKeyWithTakeover(HKEY_LOCAL_MACHINE, svcSub, KEY_READ | KEY_SET_VALUE);
        if (hKey) {
            std::wstring curVal;
            DWORD curType = REG_EXPAND_SZ;
            if (readRegString(hKey, hit.valueName.c_str(), curVal, curType)) {
                m_vault.recordRegistryBackup(hit, fullLoc, hit.valueName, curType, curVal);
            }
            if (!hit.baselineValue.empty()) {
                LONG rc = RegSetValueExW(hKey, hit.valueName.c_str(), 0, curType,
                        reinterpret_cast<const BYTE *>(hit.baselineValue.c_str()),
                        static_cast<DWORD>((hit.baselineValue.size() + 1) * sizeof(wchar_t)));
                RegCloseKey(hKey);
                res.success = (rc == ERROR_SUCCESS);
                res.summary = res.success
                        ? ("Rolled back " + wideToUtf8(hit.location) + "\\" + wideToUtf8(hit.valueName)
                                  + " to pre-hijack baseline.")
                        : "Failed to write pre-hijack baseline value.";
                return res;
            }
            RegCloseKey(hKey);
        }
        // 4. DesktopShellHijack rollback (v1.1.7: Wallpaper policy lock, screensaver, fake NameSpace, context menu, .url)
    if (hit.targetKind == TargetKind::DesktopShellHijack) {
        return remediate(hit);
    }

    return remediate(hit);
    }

    // 3. RegistryHijack (Winlogon / AppInit_DLLs / AppCertDlls) rollback
    if (hit.targetKind == TargetKind::RegistryHijack) {
        HKEY root = nullptr;
        std::wstring subKey;
        if (parseRegistryLoc(hit.location, root, subKey)) {
            if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                std::wstring curVal;
                DWORD curType = REG_SZ;
                if (readRegString(hKey, hit.valueName.c_str(), curVal, curType)) {
                    m_vault.recordRegistryBackup(hit, hit.location, hit.valueName, curType, curVal);
                }
                if (!hit.baselineValue.empty()) {
                    LONG rc = RegSetValueExW(hKey, hit.valueName.c_str(), 0, curType,
                            reinterpret_cast<const BYTE *>(hit.baselineValue.c_str()),
                            static_cast<DWORD>((hit.baselineValue.size() + 1) * sizeof(wchar_t)));
                    RegCloseKey(hKey);
                    res.success = (rc == ERROR_SUCCESS);
                    res.summary = res.success
                            ? ("Restored " + wideToUtf8(hit.valueName) + " to clean baseline.")
                            : "Failed to restore registry baseline.";
                    return res;
                }
                RegCloseKey(hKey);
            }
        }
    }

    // 4. DesktopShellHijack rollback (v1.1.7: Wallpaper policy lock, screensaver, fake NameSpace, context menu, .url)
    if (hit.targetKind == TargetKind::DesktopShellHijack) {
        return remediate(hit);
    }

    return remediate(hit);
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

    // 1.5. Synaptics PE RCDATA file-infector lossless restoration (Intel #2):
    // Backup infected PE to .zpq vault -> extract validated clean PE from RT_RCDATA\EXERESX -> atomically overwrite!
    if (hit.ruleId == "PUP.Infector.SynapticsRcdata" && !hit.filePath.empty()) {
        freezeAndTerminateProcessGroup(hit.filePath, hit.pid);
        Sleep(80);

        std::vector<uint8_t> cleanPe;
        std::string extErr;
        if (!extractSynapticsCleanPayload(hit.filePath, cleanPe, extErr)) {
            res.success = false;
            res.summary = "Synaptics lossless extraction aborted (safety check failed): " + extErr;
            return res;
        }

        std::string snapErr;
        if (auto snap = m_vault.quarantineFileCopySnapshot(hit, snapErr)) {
            res.quarantineId = snap->id;
        }

        const std::wstring tmpPath = hit.filePath + L".zeropup_restored.tmp";
        {
            std::ofstream out(std::filesystem::path(tmpPath), std::ios::binary | std::ios::trunc);
            if (!out) {
                res.success = false;
                res.summary = "Failed to create temporary restored executable alongside infected file.";
                return res;
            }
            out.write(reinterpret_cast<const char *>(cleanPe.data()),
                    static_cast<std::streamsize>(cleanPe.size()));
            out.flush();
            if (!out) {
                std::error_code rmEc;
                std::filesystem::remove(tmpPath, rmEc);
                res.success = false;
                res.summary = "Failed writing extracted clean PE payload to disk.";
                return res;
            }
        }

        SetFileAttributesW(hit.filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
        BOOL replaced = MoveFileExW(tmpPath.c_str(), hit.filePath.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!replaced && unlockFileOwnershipForQuarantine(hit.filePath)) {
            replaced = MoveFileExW(tmpPath.c_str(), hit.filePath.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
        if (replaced) {
            res.success = true;
            res.summary = "Losslessly restored clean original executable ("
                    + std::to_string(cleanPe.size())
                    + " bytes from EXERESX); infected shell backed up to Quarantine.";
            logInfo("Cleaner", "Losslessly restored Synaptics-infected PE: " + wideToUtf8(hit.filePath));
            return res;
        }

        // File locked in memory -> queue boot-time atomic replacement
        if (MoveFileExW(tmpPath.c_str(), hit.filePath.c_str(),
                    MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING)) {
            res.success = true;
            res.rebootRequired = true;
            res.summary = "Infected PE locked in memory — queued atomic lossless restoration on next reboot.";
            return res;
        }

        std::error_code rmEc;
        std::filesystem::remove(tmpPath, rmEc);
        res.success = false;
        res.summary = "Failed to atomically replace Synaptics-infected PE (error "
                + std::to_string(GetLastError()) + ").";
        return res;
    }

    std::string notes;

    // 2. Tier 1: Freeze related PUP process group (NtSuspendProcess) -> batch terminate
    int killed = 0;
    if (hit.targetKind != TargetKind::KernelDriver && hit.targetKind != TargetKind::MinifilterDriver
            && hit.targetKind != TargetKind::UserChoiceHijack
            && hit.targetKind != TargetKind::DesktopShellHijack) {
        killed = freezeAndTerminateProcessGroup(hit.filePath, hit.pid);
        if (killed > 0) {
            notes += "Froze & terminated " + std::to_string(killed) + " process(es). ";
            Sleep(120);
        }
    }

    // 3. Remove persistence / hijack handle according to target kind
    bool persistenceRemoved = false;
    bool driverServiceDisabledOrAbsent = false;

    if (hit.targetKind == TargetKind::RegistryRun) {
        persistenceRemoved = removeRegistryRunValue(hit.location, hit.valueName);
        notes += persistenceRemoved ? "Removed startup registry value. " : "Could not remove startup registry value. ";
    } else if (hit.targetKind == TargetKind::IfeoHijack) {
        persistenceRemoved = removeIfeoDebugger(hit.location);
        notes += persistenceRemoved ? "Removed IFEO Debugger hijack. " : "Could not remove IFEO key (admin required). ";
    } else if (hit.targetKind == TargetKind::WindowsService) {
        auto sr = takeServiceOwnershipAndDisableDelete(hit.location);
        persistenceRemoved = sr.disabledOk || sr.deletedOk;
        notes += persistenceRemoved ? "Disabled & deleted service. " : "Could not delete service (admin/Ring-0 locked). ";
    } else if (hit.targetKind == TargetKind::ScheduledTask) {
        persistenceRemoved = deleteScheduledTask(hit.location);
        notes += persistenceRemoved ? "Deleted scheduled task. " : "Could not delete scheduled task. ";
    } else if (hit.targetKind == TargetKind::KernelDriver || hit.targetKind == TargetKind::MinifilterDriver) {
        // Tier 2 atomic driver cleanup order:
        // (a) Scrub from any Class UpperFilters/LowerFilters first (BSOD protection)
        int scrubbed = scrubFilterFromAllWatchedClasses(hit.location, m_vault, hit);
        if (scrubbed > 0) {
            notes += "Removed driver from " + std::to_string(scrubbed) + " device class filter(s). ";
        }
        // (b) v1.1.6: Attempt lawful fltlib!FilterUnload hot-unload first (releases file lock without reboot if supported)
        std::string unloadDetail;
        if (tryUnloadMinifilter(hit.location, hit.filePath, unloadDetail)) {
            res.minifilterUnloaded = true;
            notes += unloadDetail + ". ";
            Sleep(150);
        }
        // (c) Stop, set Start=SERVICE_DISABLED (4), DeleteService, and readback-verify Start==4
        bool svcRing0 = false;
        std::string svcRing0Reason;
        driverServiceDisabledOrAbsent = ensureServiceDisabledAndVerify(
                hit.location, svcRing0, svcRing0Reason);
        persistenceRemoved = driverServiceDisabledOrAbsent || res.minifilterUnloaded || (scrubbed > 0);
        if (svcRing0) {
            res.ring0ResistanceDetected = true;
            res.resistanceReason = svcRing0Reason;
            notes += "[Ring-0 Resistance] " + svcRing0Reason + " (Tier 3 Safe Mode recommended). ";
        } else if (driverServiceDisabledOrAbsent) {
            notes += "Verified driver startup disabled (Start=4) & marked for removal. ";
        } else {
            notes += "Failed to disable driver service (may be Ring-0 protected; use Safe Mode Rescue). ";
        }
    } else if (hit.targetKind == TargetKind::ClassFilterHijack) {
        persistenceRemoved = removeFilterFromClassKey(
                hit.location, hit.valueName, hit.relatedService, m_vault, hit);
        if (persistenceRemoved) {
            notes += "Surgically removed rogue filter '" + wideToUtf8(hit.relatedService) + "'. ";
            auto sr = takeServiceOwnershipAndDisableDelete(hit.relatedService);
            driverServiceDisabledOrAbsent = (!sr.existed) || sr.disabledOk;
            if (sr.disabledOk) notes += "Disabled backing rogue driver service. ";
        } else {
            notes += "Refused or failed to modify class filter (protected OS filter or access denied). ";
        }
    } else if (hit.targetKind == TargetKind::ServiceDllHijack) {
        if (!hit.baselineValue.empty()) {
            return rollbackHijack(hit);
        }
        auto sr = takeServiceOwnershipAndDisableDelete(hit.location);
        persistenceRemoved = sr.disabledOk || sr.deletedOk;
        driverServiceDisabledOrAbsent = (!sr.existed) || sr.disabledOk;
        notes += persistenceRemoved ? "Disabled & removed hijacked svchost service. "
                                    : "Could not disable svchost service. ";
    } else if (hit.targetKind == TargetKind::RegistryHijack) {
        std::string valLow = toLowerAscii(wideToUtf8(hit.valueName));
        std::string locLow = toLowerAscii(wideToUtf8(hit.location));
        HKEY root = nullptr;
        std::wstring subKey;
        if (parseRegistryLoc(hit.location, root, subKey)) {
            if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                std::wstring curVal;
                DWORD curType = REG_SZ;
                if (readRegString(hKey, hit.valueName.c_str(), curVal, curType)) {
                    m_vault.recordRegistryBackup(hit, hit.location, hit.valueName, curType, curVal);
                }
                if (locLow.find("\\winlogon") != std::string::npos
                        && (valLow == "shell" || valLow == "userinit")) {
                    // Never leave Winlogon Shell or Userinit empty! Always restore safe OS default.
                    std::wstring safeDefault = !hit.baselineValue.empty()
                            ? hit.baselineValue
                            : (valLow == "shell" ? L"explorer.exe" : L"C:\\Windows\\system32\\userinit.exe,");
                    persistenceRemoved = RegSetValueExW(hKey, hit.valueName.c_str(), 0, REG_SZ,
                                                 reinterpret_cast<const BYTE *>(safeDefault.c_str()),
                                                 static_cast<DWORD>((safeDefault.size() + 1) * sizeof(wchar_t)))
                            == ERROR_SUCCESS;
                    notes += persistenceRemoved ? "Restored Winlogon value to clean Windows default. "
                                                : "Failed to restore Winlogon value. ";
                } else if (valLow == "appinit_dlls") {
                    wchar_t emptyStr[1] = { L'\0' };
                    DWORD zero = 0;
                    bool ok1 = RegSetValueExW(hKey, L"AppInit_DLLs", 0, REG_SZ,
                                       reinterpret_cast<const BYTE *>(emptyStr), sizeof(wchar_t))
                            == ERROR_SUCCESS;
                    RegSetValueExW(hKey, L"LoadAppInit_DLLs", 0, REG_DWORD,
                            reinterpret_cast<const BYTE *>(&zero), sizeof(DWORD));
                    persistenceRemoved = ok1;
                    notes += persistenceRemoved ? "Cleared AppInit_DLLs & disabled LoadAppInit_DLLs. "
                                                : "Failed to clear AppInit_DLLs. ";
                } else if (hit.ruleId == "HIJACK.Reg.KantuAnchor" || hit.valueName.empty()) {
                    RegCloseKey(hKey);
                    hKey = nullptr;
                    persistenceRemoved = (RegDeleteTreeW(root, subKey.c_str()) == ERROR_SUCCESS);
                    notes += persistenceRemoved ? "Deleted rogue backdoor registry anchor key. "
                                                : "Failed to delete backdoor registry key. ";
                } else {
                    persistenceRemoved = RegDeleteValueW(hKey, hit.valueName.c_str()) == ERROR_SUCCESS;
                    notes += persistenceRemoved ? "Deleted rogue registry hijack value. "
                                                : "Failed to delete registry value. ";
                }
                if (hKey) RegCloseKey(hKey);
            }
        }
    } else if (hit.targetKind == TargetKind::ComHijack) {
        HKEY root = nullptr;
        std::wstring subKey;
        if (parseRegistryLoc(hit.location, root, subKey)) {
            if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                std::wstring curVal;
                DWORD curType = REG_SZ;
                if (readRegString(hKey, L"", curVal, curType)) {
                    m_vault.recordRegistryBackup(hit, hit.location, L"", curType, curVal);
                }
                RegCloseKey(hKey);
            }
            // Delete the per-user InprocServer32/LocalServer32 override so Windows falls back to HKLM
            persistenceRemoved = RegDeleteTreeW(root, subKey.c_str()) == ERROR_SUCCESS;
            notes += persistenceRemoved ? "Removed per-user COM CLSID hijack override. "
                                        : "Failed to remove COM hijack key. ";
        }
    } else if (hit.targetKind == TargetKind::AmsiTamper) {
        std::string valLow = toLowerAscii(wideToUtf8(hit.valueName));
        HKEY root = nullptr;
        std::wstring subKey;
        if (parseRegistryLoc(hit.location, root, subKey)) {
            if (valLow == "amsienable") {
                if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                    m_vault.recordRegistryBackup(hit, hit.location, L"AmsiEnable", REG_DWORD, L"0");
                    DWORD one = 1;
                    persistenceRemoved = RegSetValueExW(hKey, L"AmsiEnable", 0, REG_DWORD,
                                                 reinterpret_cast<const BYTE *>(&one), sizeof(one))
                            == ERROR_SUCCESS;
                    RegCloseKey(hKey);
                    notes += persistenceRemoved ? "Restored WSH AmsiEnable=1. "
                                                : "Failed to restore AmsiEnable. ";
                }
            } else {
                persistenceRemoved = RegDeleteTreeW(root, subKey.c_str()) == ERROR_SUCCESS;
                notes += persistenceRemoved ? "Removed rogue AMSI registry hijack key. "
                                            : "Failed to remove AMSI hijack key. ";
            }
        }
    } else if (hit.targetKind == TargetKind::UserChoiceHijack) {
        // Never forge Microsoft UserChoice hashes (UCPD compliant) — guide user to Windows Default Apps.
        persistenceRemoved = false;
        notes += "UserChoice is OS hash-protected (UCPD compliant). Please restore via Windows Settings -> Default Apps. ";
    } else if (hit.targetKind == TargetKind::DesktopShellHijack) {
        const std::string metaLow = toLowerAscii(wideToUtf8(hit.relatedService));
        if (metaLow.find("desktop_url_shortcut") != std::string::npos) {
            // Malicious .url shortcut: directly quarantined below in Step 4 (reversible via Quarantine)
            persistenceRemoved = false;
        } else if (metaLow.find("desktop_context_menu") != std::string::npos
                || metaLow.find("desktop_namespace") != std::string::npos) {
            HKEY root = nullptr;
            std::wstring subKey;
            if (parseRegistryLoc(hit.location, root, subKey) && !subKey.empty()) {
                if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                    std::wstring curVal;
                    DWORD curType = REG_SZ;
                    if (readRegString(hKey, L"", curVal, curType)) {
                        m_vault.recordRegistryBackup(hit, hit.location, L"", curType, curVal);
                    }
                    RegCloseKey(hKey);
                }
                persistenceRemoved = (RegDeleteTreeW(root, subKey.c_str()) == ERROR_SUCCESS);
                notes += persistenceRemoved
                        ? "Removed rogue desktop shell/namespace registration (backed up to Quarantine). "
                        : "Failed to remove desktop shell/namespace key. ";
            }
        } else {
            // Wallpaper Policy Lock / SCRNSAVE.EXE / Wallpaper path hijack
            HKEY root = nullptr;
            std::wstring subKey;
            if (parseRegistryLoc(hit.location, root, subKey) && !hit.valueName.empty()) {
                if (HKEY hKey = openRegKeyWithTakeover(root, subKey, KEY_READ | KEY_SET_VALUE)) {
                    DWORD type = 0, cb = 0;
                    if (RegQueryValueExW(hKey, hit.valueName.c_str(), nullptr, &type, nullptr, &cb)
                            == ERROR_SUCCESS) {
                        if (type == REG_SZ || type == REG_EXPAND_SZ) {
                            std::wstring curVal;
                            DWORD curType = REG_SZ;
                            if (readRegString(hKey, hit.valueName.c_str(), curVal, curType)) {
                                m_vault.recordRegistryBackup(hit, hit.location, hit.valueName, curType, curVal);
                            }
                        } else if (type == REG_DWORD && cb == sizeof(DWORD)) {
                            DWORD dw = 0;
                            if (RegQueryValueExW(hKey, hit.valueName.c_str(), nullptr, &type,
                                        reinterpret_cast<LPBYTE>(&dw), &cb) == ERROR_SUCCESS) {
                                m_vault.recordRegistryBackup(
                                        hit, hit.location, hit.valueName, REG_DWORD, std::to_wstring(dw));
                            }
                        }
                    }

                    const std::string valLow = toLowerAscii(wideToUtf8(hit.valueName));
                    if (metaLow.find("wallpaper_policy_lock") != std::string::npos) {
                        persistenceRemoved = (RegDeleteValueW(hKey, hit.valueName.c_str()) == ERROR_SUCCESS);
                        notes += persistenceRemoved
                                ? "Removed hostile wallpaper lock policy (wallpaper changing unlocked). "
                                : "Failed to remove wallpaper lock policy value. ";
                    } else if (!hit.baselineValue.empty()) {
                        persistenceRemoved = (RegSetValueExW(hKey, hit.valueName.c_str(), 0, REG_SZ,
                                                      reinterpret_cast<const BYTE *>(hit.baselineValue.c_str()),
                                                      static_cast<DWORD>((hit.baselineValue.size() + 1) * sizeof(wchar_t)))
                                == ERROR_SUCCESS);
                        notes += persistenceRemoved
                                ? ("Restored " + wideToUtf8(hit.valueName) + " to pre-hijack baseline. ")
                                : ("Failed to restore " + wideToUtf8(hit.valueName) + ". ");
                    } else if (valLow == "scrnsave.exe") {
                        persistenceRemoved = (RegDeleteValueW(hKey, hit.valueName.c_str()) == ERROR_SUCCESS);
                        notes += persistenceRemoved
                                ? "Removed rogue screensaver (SCRNSAVE.EXE). "
                                : "Failed to remove SCRNSAVE.EXE. ";
                    } else {
                        wchar_t emptyStr[1] = { L'\0' };
                        persistenceRemoved = (RegSetValueExW(hKey, hit.valueName.c_str(), 0, REG_SZ,
                                                      reinterpret_cast<const BYTE *>(emptyStr), sizeof(wchar_t))
                                == ERROR_SUCCESS);
                        notes += persistenceRemoved
                                ? "Cleared hijacked desktop wallpaper registry path. "
                                : "Failed to clear wallpaper registry path. ";
                    }
                    RegCloseKey(hKey);
                }
            }
        }
    }

    // 4. Quarantine underlying binary (with Tier 1 NTFS ownership takeover & Tier 2 boot-time fallback)
    std::error_code ec;
    const bool hasFile = !hit.filePath.empty() && std::filesystem::is_regular_file(hit.filePath, ec);
    const bool isWinlogonRestore = (hit.targetKind == TargetKind::RegistryHijack
            && toLowerAscii(wideToUtf8(hit.location)).find("\\winlogon") != std::string::npos);
    // Safety guard: never quarantine the backing EXE of a UserChoice or Desktop NameSpace/ContextMenu registry entry
    // (removing the shell registration is clean & non-destructive; .url shortcuts & non-system rogue screensavers ARE quarantined).
    const std::string desktopMetaLow = toLowerAscii(wideToUtf8(hit.relatedService));
    const bool skipFileQuarantine = isWinlogonRestore
            || (hit.targetKind == TargetKind::UserChoiceHijack)
            || (hit.targetKind == TargetKind::DesktopShellHijack
                    && desktopMetaLow.find("desktop_url_shortcut") == std::string::npos
                    && (desktopMetaLow.find("screensaver_ad") == std::string::npos
                            || isUnderWindowsSystemDir(hit.filePath)));

    if (hasFile && !skipFileQuarantine) {
        std::string qErr;
        auto q = m_vault.quarantineFile(hit, qErr);
        if (!q) {
            // Tier 1 retry: take NTFS ownership & unlock ACL in case PUP locked file permissions
            if (unlockFileOwnershipForQuarantine(hit.filePath)) {
                q = m_vault.quarantineFile(hit, qErr);
            }
        }

        if (q) {
            res.quarantineId = q->id;
            res.success = true;
            notes += "File moved to quarantine (" + q->id + ").";
        } else {
            // Tier 2 Boot-Time Cleanup fallback for in-memory locked drivers/DLLs:
            // For kernel drivers, ONLY schedule boot deletion if service is confirmed DISABLED!
            const bool isDriver = (hit.targetKind == TargetKind::KernelDriver
                    || hit.targetKind == TargetKind::MinifilterDriver
                    || hit.targetKind == TargetKind::ClassFilterHijack);
            const bool allowedToQueue = !isDriver || driverServiceDisabledOrAbsent;

            std::string bootErr;
            bool bootRing0Tampered = false;
            if (allowedToQueue && scheduleBootDeleteAndVerify(hit.filePath, bootRing0Tampered, bootErr)) {
                std::string snapErr;
                if (auto snap = m_vault.quarantineFileCopySnapshot(hit, snapErr)) {
                    res.quarantineId = snap->id;
                }
                res.rebootRequired = true;
                res.success = true;
                notes += "File locked in memory — verified Start=4 & PendingFileRenameOperations queued (reboot required).";
            } else if (bootRing0Tampered) {
                res.ring0ResistanceDetected = true;
                if (res.resistanceReason.empty()) {
                    res.resistanceReason = bootErr;
                }
                res.rebootRequired = true;
                res.success = false;
                notes += "[Ring-0 Resistance] " + bootErr + " — escalate to Safe Mode Rescue (Tier 3).";
            } else {
                res.success = persistenceRemoved;
                notes += "Quarantine warning: " + qErr;
                if (!bootErr.empty()) {
                    notes += " (" + bootErr + ")";
                }
            }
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
