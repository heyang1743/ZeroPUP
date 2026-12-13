#include "common/hardening.h"

#include <windows.h>

namespace zeropup {

bool applyProcessHardening()
{
    // Restrict implicit DLL search to application dir + System32 (defeats CWD DLL hijacking)
    SetDllDirectoryW(L"");
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (hKernel32) {
        using SetDefaultDllDirectoriesFn = BOOL(WINAPI *)(DWORD);
        if (auto fnSetDefault = reinterpret_cast<SetDefaultDllDirectoriesFn>(
                    GetProcAddress(hKernel32, "SetDefaultDllDirectories"))) {
            fnSetDefault(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    }

    // Terminate immediately on heap corruption
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);

    // Disable remote/low-mandatory image loads (Win8+ dynamic call for Windows 7 SP1 compatibility)
    if (hKernel32) {
        using SetProcessMitigationPolicyFn = BOOL(WINAPI *)(PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
        if (auto fnMit = reinterpret_cast<SetProcessMitigationPolicyFn>(
                    GetProcAddress(hKernel32, "SetProcessMitigationPolicy"))) {
            PROCESS_MITIGATION_IMAGE_LOAD_POLICY imgPolicy {};
            imgPolicy.NoRemoteImages = 1;
            imgPolicy.NoLowMandatoryLabelImages = 1;
            fnMit(ProcessImageLoadPolicy, &imgPolicy, sizeof(imgPolicy));
        }
    }

    return true;
}

bool enableDebugPrivilege()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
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

bool isProcessElevated()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        return false;
    }
    TOKEN_ELEVATION elev {};
    DWORD sz = sizeof(elev);
    bool elevated = false;
    if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &sz)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(hToken);
    return elevated;
}

} // namespace zeropup
