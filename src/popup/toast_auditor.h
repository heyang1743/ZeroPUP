#pragma once

#include <windows.h>

#include <functional>
#include <string>
#include <vector>

namespace zeropup {

struct ToastSenderItem {
    std::string appId;
    std::string displayName;
    std::string hive;               // "HKCU" | "HKLM"
    bool showInSettingsHidden = false; // ShowInSettings == 0 (rogue anti-disable trick!)
    bool knownAdSender = false;
    bool notificationsDisabled = false; // HKCU Notifications\Settings\<appId>\Enabled == 0
};

using GuardFixHklmToastFn = std::function<bool(const std::string &appId, std::string &outErr)>;

class ToastAuditor
{
public:
    // Returns true on Windows 10/11 (major >= 10); false on Windows 7/8.x.
    static bool isWindows10OrNewer();

    // Scan AppUserModelId & HKCU Notification Settings for rogue hidden-switch or ad Toast senders.
    // Optional sandbox overrides allow clean isolated unit testing under a temporary HKCU key.
    static std::vector<ToastSenderItem> scan(
            HKEY sandboxRoot = nullptr,
            const std::wstring &sandboxAppIdSubkey = {},
            const std::wstring &sandboxNotifSubkey = {});

    // Restore ShowInSettings=1 (via HKCU directly or via GuardSvc zero-UAC RPC for HKLM)
    // and set HKCU Notifications\Settings\<appId>\Enabled=0 to silence the ad toast.
    static bool muteAndRestoreVisibility(
            const ToastSenderItem &item,
            const GuardFixHklmToastFn &guardFixHklm,
            std::string &outSummary,
            HKEY sandboxRoot = nullptr,
            const std::wstring &sandboxAppIdSubkey = {},
            const std::wstring &sandboxNotifSubkey = {});
};

} // namespace zeropup
