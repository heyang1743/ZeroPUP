#include "core/security/system_hardening.h"

#include <windows.h>

namespace zeropup {

namespace {

bool readHklmDword(const wchar_t *subKey, const wchar_t *valueName, DWORD &outVal)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = sizeof(outVal);
    DWORD val = 0;
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type,
            reinterpret_cast<LPBYTE>(&val), &cb);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && type == REG_DWORD) {
        outVal = val;
        return true;
    }
    return false;
}

} // namespace

SystemHardeningStatus querySystemHardeningStatus()
{
    SystemHardeningStatus st;

    DWORD val = 0;
    if (readHklmDword(
                L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                L"Enabled", val)) {
        st.hvciEnabled = (val == 1);
    }

    if (readHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                L"UEFISecureBootEnabled", val)) {
        st.secureBootEnabled = (val == 1);
    }

    if (readHklmDword(L"SYSTEM\\CurrentControlSet\\Services\\UCPD", L"Start", val)) {
        st.ucpdPresent = true;
        st.ucpdEnabled = (val != SERVICE_DISABLED);
    }

    // Credential Guard (VBS VTL 1 LSAISO isolation): check LsaCfgFlags >= 1 or DeviceGuard Scenario Enabled == 1
    if (readHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LsaCfgFlags", val) && val >= 1) {
        st.credentialGuardEnabled = true;
    } else if (readHklmDword(
                       L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard",
                       L"Enabled", val)
            && val == 1) {
        st.credentialGuardEnabled = true;
    }

    // LSA Protection (RunAsPPL = 1 with UEFI lock, or 2 without UEFI lock)
    if (readHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RunAsPPL", val)
            && (val == 1 || val == 2)) {
        st.lsaRunAsPplEnabled = true;
    }

    return st;
}

} // namespace zeropup
