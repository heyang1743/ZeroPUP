#include "popup/toast_auditor.h"
#include "common/paths.h"

#include <algorithm>
#include <unordered_map>

namespace zeropup {

namespace {

bool queryRegDword(HKEY hKey, const wchar_t *name, DWORD &outVal)
{
    DWORD type = 0, cb = sizeof(DWORD), val = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS
            && type == REG_DWORD) {
        outVal = val;
        return true;
    }
    return false;
}

std::wstring queryRegString(HKEY hKey, const wchar_t *name)
{
    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_SZ && type != REG_EXPAND_SZ) || cb == 0) {
        return {};
    }
    std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb) != ERROR_SUCCESS) {
        return {};
    }
    buf.resize(cb / sizeof(wchar_t));
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return buf;
}

bool isKnownAdAppIdLower(const std::string &appIdLower)
{
    static const char *kAdHints[] = {
        "sogou.ime.systoast",
        "sogou",
        "wpsnotify",
        "kingsoft",
        "2345",
        "360",
        "ludashi",
        "kuaizip",
        "driverwizard",
        "heheshield",
        "kantu",
        "systoast.biz",
        "mininews"
    };
    for (const char *h : kAdHints) {
        if (appIdLower.find(h) != std::string::npos) return true;
    }
    return false;
}

bool isCoreMicrosoftSystemAppIdLower(const std::string &appIdLower)
{
    return appIdLower.starts_with("microsoft.windows.")
            || appIdLower.starts_with("windows.systemtoast.")
            || appIdLower.starts_with("windows.immersivecontrolpanel")
            || appIdLower.starts_with("microsoft.sec");
}

void enumerateAppIdHive(HKEY rootKey, const std::wstring &subkey, const std::string &hiveLabel,
                        std::unordered_map<std::string, ToastSenderItem> &items)
{
    HKEY hParent = nullptr;
    if (RegOpenKeyExW(rootKey, subkey.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &hParent) != ERROR_SUCCESS || !hParent) {
        return;
    }

    DWORD idx = 0;
    wchar_t nameBuf[512] = {};
    for (;;) {
        DWORD nameLen = 512;
        LONG rc = RegEnumKeyExW(hParent, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;

        HKEY hChild = nullptr;
        if (RegOpenKeyExW(hParent, nameBuf, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &hChild) != ERROR_SUCCESS
                || !hChild) {
            continue;
        }
        const std::string appId = wideToUtf8(std::wstring(nameBuf, nameLen));
        const std::string appIdLower = toLowerAscii(appId);

        DWORD showInSettings = 1;
        const bool hasShow = queryRegDword(hChild, L"ShowInSettings", showInSettings);
        const bool hidden = hasShow && (showInSettings == 0);
        const bool knownAd = isKnownAdAppIdLower(appIdLower);
        const std::string disp = wideToUtf8(queryRegString(hChild, L"DisplayName"));
        RegCloseKey(hChild);

        if (isCoreMicrosoftSystemAppIdLower(appIdLower) && !hidden) {
            continue;
        }
        // Surface hidden-switch traps, known ad senders, or any non-Microsoft third-party AppUserModelId
        if (hidden || knownAd || !appIdLower.starts_with("microsoft.")) {
            auto &entry = items[appIdLower];
            if (entry.appId.empty()) {
                entry.appId = appId;
                entry.hive = hiveLabel;
            }
            if (!disp.empty() && entry.displayName.empty()) {
                entry.displayName = disp;
            }
            if (hidden) {
                entry.showInSettingsHidden = true;
                entry.hive = hiveLabel;
            }
            if (knownAd) entry.knownAdSender = true;
        }
    }
    RegCloseKey(hParent);
}

} // namespace

bool ToastAuditor::isWindows10OrNewer()
{
    using RtlGetNtVersionNumbersFn = void(WINAPI *)(LPDWORD, LPDWORD, LPDWORD);
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return false;
    auto fn = reinterpret_cast<RtlGetNtVersionNumbersFn>(
            GetProcAddress(hNt, "RtlGetNtVersionNumbers"));
    if (!fn) return false;
    DWORD maj = 0, min = 0, build = 0;
    fn(&maj, &min, &build);
    return maj >= 10;
}

std::vector<ToastSenderItem> ToastAuditor::scan(
        HKEY sandboxRoot,
        const std::wstring &sandboxAppIdSubkey,
        const std::wstring &sandboxNotifSubkey)
{
    std::unordered_map<std::string, ToastSenderItem> items;

    if (sandboxRoot) {
        enumerateAppIdHive(sandboxRoot, sandboxAppIdSubkey, "HKCU", items);
    } else {
        enumerateAppIdHive(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\AppUserModelId", "HKLM", items);
        enumerateAppIdHive(HKEY_CURRENT_USER, L"Software\\Classes\\AppUserModelId", "HKCU", items);
    }

    // Check HKCU Notifications\Settings\<AppId>\Enabled
    HKEY notifRoot = sandboxRoot ? sandboxRoot : HKEY_CURRENT_USER;
    const std::wstring notifSub = sandboxRoot
            ? sandboxNotifSubkey
            : L"Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings";

    HKEY hNotif = nullptr;
    if (RegOpenKeyExW(notifRoot, notifSub.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &hNotif)
            == ERROR_SUCCESS && hNotif) {
        DWORD idx = 0;
        wchar_t nameBuf[512] = {};
        for (;;) {
            DWORD nameLen = 512;
            LONG rc = RegEnumKeyExW(hNotif, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) continue;
            const std::string appId = wideToUtf8(std::wstring(nameBuf, nameLen));
            const std::string low = toLowerAscii(appId);
            HKEY hChild = nullptr;
            DWORD enabled = 1;
            bool hasEnabled = false;
            if (RegOpenKeyExW(hNotif, nameBuf, 0, KEY_QUERY_VALUE, &hChild) == ERROR_SUCCESS && hChild) {
                hasEnabled = queryRegDword(hChild, L"Enabled", enabled);
                RegCloseKey(hChild);
            }
            auto it = items.find(low);
            if (it != items.end()) {
                it->second.notificationsDisabled = hasEnabled && (enabled == 0);
            } else if (!isCoreMicrosoftSystemAppIdLower(low) && isKnownAdAppIdLower(low)) {
                ToastSenderItem t;
                t.appId = appId;
                t.hive = "HKCU";
                t.knownAdSender = true;
                t.notificationsDisabled = hasEnabled && (enabled == 0);
                items[low] = std::move(t);
            }
        }
        RegCloseKey(hNotif);
    }

    std::vector<ToastSenderItem> out;
    out.reserve(items.size());
    for (auto &kv : items) {
        out.push_back(std::move(kv.second));
    }
    std::sort(out.begin(), out.end(), [](const ToastSenderItem &a, const ToastSenderItem &b) {
        const int scoreA = (a.showInSettingsHidden ? 4 : 0) + (a.knownAdSender ? 2 : 0)
                + (!a.notificationsDisabled ? 1 : 0);
        const int scoreB = (b.showInSettingsHidden ? 4 : 0) + (b.knownAdSender ? 2 : 0)
                + (!b.notificationsDisabled ? 1 : 0);
        if (scoreA != scoreB) return scoreA > scoreB;
        return a.appId < b.appId;
    });
    return out;
}

bool ToastAuditor::muteAndRestoreVisibility(
        const ToastSenderItem &item,
        const GuardFixHklmToastFn &guardFixHklm,
        std::string &outSummary,
        HKEY sandboxRoot,
        const std::wstring &sandboxAppIdSubkey,
        const std::wstring &sandboxNotifSubkey)
{
    if (item.appId.empty()) {
        outSummary = "Empty AppUserModelId";
        return false;
    }
    const std::wstring appIdW = utf8ToWide(item.appId);
    bool unhid = false;
    bool muted = false;

    // 1. Restore ShowInSettings = 1 if hidden
    if (item.showInSettingsHidden) {
        if (sandboxRoot || item.hive == "HKCU") {
            HKEY root = sandboxRoot ? sandboxRoot : HKEY_CURRENT_USER;
            std::wstring keyPath = (sandboxRoot ? sandboxAppIdSubkey : L"Software\\Classes\\AppUserModelId")
                    + L"\\" + appIdW;
            HKEY hKey = nullptr;
            if (RegOpenKeyExW(root, keyPath.c_str(), 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS && hKey) {
                DWORD one = 1;
                if (RegSetValueExW(hKey, L"ShowInSettings", 0, REG_DWORD,
                            reinterpret_cast<const BYTE *>(&one), sizeof(one)) == ERROR_SUCCESS) {
                    unhid = true;
                }
                RegCloseKey(hKey);
            }
        } else {
            // HKLM AppUserModelId: delegate zero-UAC to ZeroPUPGuardSvc!
            std::string gerr;
            if (guardFixHklm && guardFixHklm(item.appId, gerr)) {
                unhid = true;
            } else {
                // Direct fallback when running elevated without GuardSvc
                std::wstring keyPath = L"SOFTWARE\\Classes\\AppUserModelId\\" + appIdW;
                HKEY hKey = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey)
                        == ERROR_SUCCESS && hKey) {
                    DWORD one = 1;
                    if (RegSetValueExW(hKey, L"ShowInSettings", 0, REG_DWORD,
                                reinterpret_cast<const BYTE *>(&one), sizeof(one)) == ERROR_SUCCESS) {
                        unhid = true;
                    }
                    RegCloseKey(hKey);
                }
            }
        }
    }

    // 2. Disable notifications cleanly in HKCU (always works without UAC!)
    HKEY notifRoot = sandboxRoot ? sandboxRoot : HKEY_CURRENT_USER;
    std::wstring notifKeyPath = (sandboxRoot
                    ? sandboxNotifSubkey
                    : L"Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings")
            + L"\\" + appIdW;
    HKEY hNotif = nullptr;
    if (RegCreateKeyExW(notifRoot, notifKeyPath.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hNotif, nullptr)
            == ERROR_SUCCESS && hNotif) {
        DWORD zero = 0;
        if (RegSetValueExW(hNotif, L"Enabled", 0, REG_DWORD,
                    reinterpret_cast<const BYTE *>(&zero), sizeof(zero)) == ERROR_SUCCESS) {
            muted = true;
        }
        RegCloseKey(hNotif);
    }

    outSummary = muted
            ? (unhid ? "已恢复系统通知可见开关并彻底静音" : "已彻底静音该应用系统通知")
            : "写入通知静音键失败";
    return muted;
}

} // namespace zeropup
