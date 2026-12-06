#pragma once

#include <string>

namespace zeropup {

// Pure user-mode self-defense & anti-tamper primitives:
// 1. Process & thread kernel object DACLs denying external terminate/suspend/VM write.
// 2. SID-safe NTFS directory DACL hardening for Program Files & ProgramData (SYSTEM-only write).
// 3. Clean maintenance unlock for authorized Inno Setup upgrades & uninstalls.
// 4. Daemon extra mitigations (ExtensionPointDisable + DynamicCode).
class SelfDefense
{
public:
    static bool setProcessProtected(bool enable, std::string *outError = nullptr);
    static bool setCurrentThreadProtected(bool enable);
    static bool applyDaemonExtraMitigations();
    static bool isProcessDaclProtected();

    // Harden or unlock NTFS ACL on an installation/data directory using language-independent SDDL SIDs.
    // - locked=true, allowUsersRead=true  (Program Files\ZeroPUP): SYSTEM=Full, Admins=RX, Users=RX
    // - locked=true, allowUsersRead=false (ProgramData\ZeroPUP):   SYSTEM=Full, Admins=RX, Users=none
    // - locked=false (maintenance unlock):                         SYSTEM=Full, Admins=Full (+ Users=RX if allowUsersRead)
    static bool setDirectoryHardened(
            const std::wstring &dirPath, bool locked, bool allowUsersRead, std::string *outError = nullptr);
};

} // namespace zeropup
