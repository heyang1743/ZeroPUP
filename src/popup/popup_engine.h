#pragma once

#include "common/minijson.h"

#include <windows.h>

#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace zeropup {

struct PopupWindowSnapshot {
    HWND hwnd = nullptr;
    DWORD pid = 0;
    std::string processNameLower;
    std::wstring exePath;
    std::wstring className;
    std::wstring title;
    DWORD style = 0;
    DWORD exStyle = 0;
    RECT rect {};
    RECT workArea {};
    bool isTopMost = false;
    bool isToolWindow = false;
    bool isBorderless = false;
    bool isBottomRightCorner = false;
    bool isOwnedOrPopup = false;
    std::string capturedAt;

    int width() const { return static_cast<int>(rect.right - rect.left); }
    int height() const { return static_cast<int>(rect.bottom - rect.top); }
};

struct PopupRule {
    std::string id;
    std::string name;
    bool enabled = true;
    bool builtIn = false;
    std::vector<std::string> processNamesLower;
    std::vector<std::string> exePathContainsLower;
    std::vector<std::string> classNamesLower;
    std::vector<std::string> classNameContainsLower;
    std::vector<std::string> titleContainsLower;
    bool requireBorderlessOrTopMost = false;
    bool requireBottomRight = false;
    int maxWidth = 0;
    int maxHeight = 0;
    std::string action = "close"; // "close" | "hide" | "terminate"
    bool allowTerminateDedicated = false;
};

struct PopupAllowRule {
    std::string id;
    std::string processNameLower;
    std::string classNameLower;
    std::string note;
    std::string createdAt;
};

struct PopupBlockRecord {
    std::string id;
    std::string timestamp;
    std::string ruleId;
    std::string ruleName;
    std::string processName;
    std::wstring exePath;
    std::wstring className;
    std::wstring title;
    std::string actionTaken;
};

struct PopupMatchResult {
    PopupRule rule;
    std::string reason;
};

// Holds a FILE_SHARE_READ-only handle on a file while ZeroPUPPopupBlocker is running,
// preventing external processes (even elevated scripts) from deleting or overwriting the file
// with ERROR_SHARING_VIOLATION — zero UAC, zero ACL lockouts, 100% Win7~Win11 compatible.
class FileDeleteWriteLock
{
public:
    FileDeleteWriteLock() = default;
    ~FileDeleteWriteLock();

    FileDeleteWriteLock(const FileDeleteWriteLock &) = delete;
    FileDeleteWriteLock &operator=(const FileDeleteWriteLock &) = delete;

    bool acquire(const std::wstring &filePath);
    void release();
    bool isLocked() const;

private:
    HANDLE m_handle = INVALID_HANDLE_VALUE;
    std::wstring m_path;
};

// Optional callbacks to sync user rules with ZeroPUPGuardSvc (LocalSystem SYSTEM-locked vault).
using GuardGetRulesFn = std::function<bool(std::string &outJson, std::string &outErr)>;
using GuardSaveRulesFn = std::function<bool(const std::string &json, std::string &outErr)>;

class PopupEngine
{
public:
    PopupEngine() = default;
    ~PopupEngine();

    // Initialize storage paths and load built-in + user rules with 4-layer anti-tamper fallback.
    // Built-in rules fall back seamlessly to compile-time .rdata kEmbeddedPopupRulesBytes if
    // rules/popup_rules.json is deleted or corrupted on disk.
    bool init(const std::wstring &builtInRulesPath,
              const std::wstring &userRulesPrimaryPath,
              const std::wstring &userRulesMirrorPath,
              const std::wstring &historyPath,
              GuardGetRulesFn guardGet = nullptr,
              GuardSaveRulesFn guardSave = nullptr);

    void reloadAll();

    // Hard-coded zero-false-positive guardrail (OS shell, IME, ZeroPUP itself, etc.).
    static bool isProtectedSystemWindow(const PopupWindowSnapshot &snap);

    // Returns true if the process is a known major user host app (office/browser/IME/chat)
    // that must NEVER be hard-terminated even if a user accidentally marks a rule terminate.
    static bool isMainHostProcessNeverTerminate(const std::string &processNameLower);

    // Evaluate a window snapshot against guardrails, allowlist, and enabled rules.
    std::optional<PopupMatchResult> evaluate(const PopupWindowSnapshot &snap) const;

    // Build a targeted custom rule from a picked or recently-seen popup window snapshot.
    static PopupRule buildUserRuleFromSnapshot(const PopupWindowSnapshot &snap,
                                               const std::string &customName = {},
                                               bool allowTerminateDedicated = false);

    // Rule & allowlist mutations (automatically release FILE_SHARE_READ lock, save primary + mirror
    // + GuardSvc vault, and re-acquire lock).
    bool addUserRule(PopupRule rule, std::string &outError);
    bool removeUserRule(const std::string &ruleId);
    bool setRuleEnabled(const std::string &ruleId, bool enabled);
    bool addAllowRule(const std::string &processNameLower,
                      const std::string &classNameLower,
                      const std::string &note = {});
    bool removeAllowRule(const std::string &allowId);

    // Export / import custom user rules JSON for backup or sharing.
    std::string exportUserRulesJson() const;
    bool importUserRulesJson(const std::string &jsonText, int &outImportedCount, std::string &outError);

    // History & recent floating window candidates.
    void recordBlocked(const PopupWindowSnapshot &snap,
                       const PopupRule &rule,
                       const std::string &actionTaken);
    void clearHistory();
    void recordRecentFloatingCandidate(const PopupWindowSnapshot &snap);

    // Check if primary user rules file was externally wiped/missing and self-heal from RAM.
    bool verifyAndHealLocalFiles();

    // Accessors
    std::vector<PopupRule> allRules() const;
    std::vector<PopupAllowRule> allowRules() const;
    std::vector<PopupBlockRecord> history() const;
    std::vector<PopupWindowSnapshot> recentFloatingCandidates() const;
    uint64_t totalBlockedCount() const;
    bool usedEmbeddedFallback() const;
    bool recoveredFromMirror() const;
    bool syncedWithGuardSvc() const;
    bool isUserFileLocked() const;

    // Canonical user-state serialization helpers (also used by tests & GuardSvc).
    static std::string getEmbeddedBuiltInRulesJson();
    static bool parseBuiltInRulesJson(const std::string &jsonText, std::vector<PopupRule> &outRules);

private:
    bool loadBuiltInRulesLocked();
    bool loadUserStateLocked();
    bool saveUserStateLocked(std::string &outError);
    std::string serializeUserStateLocked() const;
    bool deserializeUserStateLocked(const std::string &jsonText, bool verifyIntegrityHash);
    void loadHistoryLocked();
    void saveHistoryLocked() const;

    mutable std::mutex m_mutex;
    std::wstring m_builtInRulesPath;
    std::wstring m_userRulesPrimaryPath;
    std::wstring m_userRulesMirrorPath;
    std::wstring m_historyPath;

    GuardGetRulesFn m_guardGet;
    GuardSaveRulesFn m_guardSave;
    FileDeleteWriteLock m_userFileLock;

    std::vector<PopupRule> m_builtInRules;
    std::vector<PopupRule> m_userRules;
    std::unordered_set<std::string> m_disabledBuiltInIds;
    std::vector<PopupAllowRule> m_allowRules;
    std::vector<PopupBlockRecord> m_history;
    std::deque<PopupWindowSnapshot> m_recentCandidates;

    uint64_t m_totalBlocked = 0;
    uint64_t m_seq = 1;
    bool m_usedEmbeddedFallback = false;
    bool m_recoveredFromMirror = false;
    bool m_syncedWithGuardSvc = false;
};

} // namespace zeropup
