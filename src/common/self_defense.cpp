#include "common/self_defense.h"
#include "common/logger.h"
#include "common/paths.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <filesystem>
#include <vector>

namespace zeropup {

namespace {

std::atomic<bool> g_daclActive { false };

bool enableTokenPrivilege(const wchar_t *privName)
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

bool applySddlToKernelObject(HANDLE hObj, const wchar_t *sddl, std::string *outError)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, &sd, nullptr)) {
        if (outError) {
            *outError = "ConvertStringSecurityDescriptorToSecurityDescriptorW failed ("
                    + std::to_string(GetLastError()) + ")";
        }
        return false;
    }

    PACL dacl = nullptr;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) && daclPresent) {
        DWORD rc = SetSecurityInfo(hObj, SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, dacl, nullptr);
        if (rc == ERROR_SUCCESS) {
            ok = true;
        } else if (outError) {
            *outError = "SetSecurityInfo failed (error " + std::to_string(rc) + ")";
        }
    }

    LocalFree(sd);
    return ok;
}

bool takeOwnershipToAdmins(const std::wstring &path)
{
    enableTokenPrivilege(SE_TAKE_OWNERSHIP_NAME);
    enableTokenPrivilege(SE_RESTORE_NAME);
    enableTokenPrivilege(SE_BACKUP_NAME);

    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
        return false;
    }

    std::wstring mutablePath = path;
    DWORD rc = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION, adminSid, nullptr, nullptr, nullptr);
    FreeSid(adminSid);
    return rc == ERROR_SUCCESS;
}

bool applyDaclToPath(const std::wstring &path, SECURITY_INFORMATION secInfo, PACL dacl, bool tryTakeOwnership)
{
    std::wstring mutablePath = path;
    DWORD rc = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            secInfo, nullptr, nullptr, dacl, nullptr);
    if (rc == ERROR_ACCESS_DENIED && tryTakeOwnership) {
        if (takeOwnershipToAdmins(path)) {
            rc = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
                    secInfo, nullptr, nullptr, dacl, nullptr);
        }
    }
    return rc == ERROR_SUCCESS;
}

} // namespace

bool SelfDefense::setProcessProtected(bool enable, std::string *outError)
{
    if (enable) {
        // Pure whitelist Protected DACL (D:P):
        //   - LocalSystem (SY): Generic All (ensures Windows SCM / OS never gets self-denied!)
        //   - Administrators (BA) & Authenticated Users (AU): SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x00101000) ONLY.
        //   - Everything else (PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE,
        //     PROCESS_CREATE_THREAD, WRITE_DAC, WRITE_OWNER) is implicitly DENIED by the Windows kernel.
        // Note: Avoids `(D;;...;;;WD)` because `WD` (Everyone) includes `SY` and would deny LocalSystem!
        constexpr const wchar_t *kHardenedProcSddl =
                L"D:P"
                L"(A;;GA;;;SY)"
                L"(A;;0x00101000;;;BA)"
                L"(A;;0x00101000;;;AU)";

        bool ok = applySddlToKernelObject(GetCurrentProcess(), kHardenedProcSddl, outError);
        if (ok) {
            g_daclActive.store(true);
            setCurrentThreadProtected(true);
            logInfo("SelfDefense", "Hardened process & thread DACL enabled (whitelist D:P)");
        }
        return ok;
    } else {
        constexpr const wchar_t *kNormalProcSddl =
                L"D:"
                L"(A;;GA;;;SY)"
                L"(A;;GA;;;BA)"
                L"(A;;GA;;;OW)";
        bool ok = applySddlToKernelObject(GetCurrentProcess(), kNormalProcSddl, outError);
        if (ok) {
            g_daclActive.store(false);
            setCurrentThreadProtected(false);
            logInfo("SelfDefense", "Process & thread DACL unlocked");
        }
        return ok;
    }
}

bool SelfDefense::setCurrentThreadProtected(bool enable)
{
    if (enable) {
        // Pure whitelist Protected DACL: SY=GA, BA/AU=SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION (0x00100800).
        // Denies THREAD_TERMINATE, THREAD_SUSPEND_RESUME, THREAD_SET_CONTEXT to non-SYSTEM callers.
        constexpr const wchar_t *kHardenedThreadSddl =
                L"D:P"
                L"(A;;GA;;;SY)"
                L"(A;;0x00100800;;;BA)"
                L"(A;;0x00100800;;;AU)";
        return applySddlToKernelObject(GetCurrentThread(), kHardenedThreadSddl, nullptr);
    } else {
        constexpr const wchar_t *kNormalThreadSddl =
                L"D:"
                L"(A;;GA;;;SY)"
                L"(A;;GA;;;BA)"
                L"(A;;GA;;;OW)";
        return applySddlToKernelObject(GetCurrentThread(), kNormalThreadSddl, nullptr);
    }
}

bool SelfDefense::applyDaemonExtraMitigations()
{
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel32) {
        return true;
    }
    using SetProcessMitigationPolicyFn = BOOL(WINAPI *)(PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
    auto fnMit = reinterpret_cast<SetProcessMitigationPolicyFn>(
            GetProcAddress(hKernel32, "SetProcessMitigationPolicy"));
    if (!fnMit) {
        return true; // Gracefully skipped on Windows 7 SP1
    }

    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extPolicy {};
    extPolicy.DisableExtensionPoints = 1;
    fnMit(ProcessExtensionPointDisablePolicy, &extPolicy, sizeof(extPolicy));

    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynPolicy {};
    dynPolicy.ProhibitDynamicCode = 1;
    fnMit(ProcessDynamicCodePolicy, &dynPolicy, sizeof(dynPolicy));

    return true;
}

bool SelfDefense::isProcessDaclProtected()
{
    return g_daclActive.load();
}

bool SelfDefense::setDirectoryHardened(
        const std::wstring &dirPath, bool locked, bool allowUsersRead, std::string *outError)
{
    std::error_code ec;
    if (dirPath.empty() || !std::filesystem::exists(dirPath, ec)) {
        if (outError) *outError = "Target directory does not exist";
        return false;
    }

    // Well-known language-independent SIDs:
    //   SY = S-1-5-18 (LocalSystem)
    //   BA = S-1-5-32-544 (BUILTIN\Administrators)
    //   BU = S-1-5-32-545 (BUILTIN\Users)
    //   0x1200A9 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
    // On unlock (locked=false), recursively clear protected DACLs and take ownership if needed
    // (e.g., offline Safe-Mode / crashed-service uninstall where SYSTEM owns files inside ProgramData).
    const wchar_t *sddl = nullptr;
    SECURITY_INFORMATION secInfo = DACL_SECURITY_INFORMATION;
    if (locked) {
        secInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
        sddl = allowUsersRead
                ? L"D:P(A;OICI;FA;;;SY)(A;OICI;0x1200A9;;;BA)(A;OICI;0x1200A9;;;BU)"
                : L"D:P(A;OICI;FA;;;SY)(A;OICI;0x1200A9;;;BA)";
    } else {
        secInfo |= UNPROTECTED_DACL_SECURITY_INFORMATION;
        sddl = allowUsersRead
                ? L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;BU)"
                : L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    }

    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, &sd, nullptr)) {
        if (outError) {
            *outError = "ConvertStringSecurityDescriptorToSecurityDescriptorW failed ("
                    + std::to_string(GetLastError()) + ")";
        }
        return false;
    }

    PACL dacl = nullptr;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) && daclPresent) {
        // Apply to root directory first (with emergency SeTakeOwnership fallback when unlocking)
        ok = applyDaclToPath(dirPath, secInfo, dacl, !locked);

        // Propagate cleanly across existing subdirectories and files so SYSTEM-owned child files
        // never remain locked out during offline maintenance/uninstall.
        auto opt = std::filesystem::directory_options::skip_permission_denied;
        for (auto it = std::filesystem::recursive_directory_iterator(dirPath, opt, ec);
                it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            applyDaclToPath(it->path().wstring(), secInfo, dacl, !locked);
        }

        if (ok) {
            logInfo("SelfDefense", std::string(locked ? "Locked NTFS ACL recursively on "
                                                      : "Unlocked NTFS ACL recursively on ")
                            + wideToUtf8(dirPath));
        } else if (outError) {
            *outError = "SetNamedSecurityInfoW failed on root directory";
        }
    }

    LocalFree(sd);
    return ok;
}

} // namespace zeropup
