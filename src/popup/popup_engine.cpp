#include "popup/popup_engine.h"
#include "common/paths.h"
#include "common/sha256.h"
#include "embedded_popup_rules.h"

#include <algorithm>
#include <filesystem>

namespace zeropup {

namespace {

bool containsInsensitive(const std::string &haystackLower, const std::string &needleLower)
{
    return !needleLower.empty() && haystackLower.find(needleLower) != std::string::npos;
}

std::vector<std::string> readLowerStringArray(const minijson::Value &v)
{
    std::vector<std::string> out;
    if (!v.isArray()) return out;
    for (const auto &item : v.asArray()) {
        std::string s = toLowerAscii(item.asString());
        if (!s.empty()) out.push_back(std::move(s));
    }
    return out;
}

minijson::Value writeStringArray(const std::vector<std::string> &vec)
{
    minijson::Value arr = minijson::Value::array();
    for (const auto &s : vec) {
        arr.push(s);
    }
    return arr;
}

PopupRule ruleFromJson(const minijson::Value &obj, bool builtIn)
{
    PopupRule r;
    r.id = obj.get("id").asString();
    r.name = obj.get("name").asString();
    r.enabled = obj.get("enabled").asBool(true);
    r.builtIn = builtIn;
    r.processNamesLower = readLowerStringArray(obj.get("process_names"));
    r.exePathContainsLower = readLowerStringArray(obj.get("exe_path_contains"));
    r.classNamesLower = readLowerStringArray(obj.get("class_names"));
    r.classNameContainsLower = readLowerStringArray(obj.get("class_name_contains"));
    r.titleContainsLower = readLowerStringArray(obj.get("title_contains"));
    r.requireBorderlessOrTopMost = obj.get("require_borderless_or_topmost").asBool(false);
    r.requireBottomRight = obj.get("require_bottom_right").asBool(false);
    r.maxWidth = obj.get("max_width").asInt(0);
    r.maxHeight = obj.get("max_height").asInt(0);
    r.action = toLowerAscii(obj.get("action").asString("close"));
    if (r.action != "close" && r.action != "hide" && r.action != "terminate") {
        r.action = "close";
    }
    r.allowTerminateDedicated = obj.get("allow_terminate_dedicated").asBool(false);
    return r;
}

minijson::Value ruleToJson(const PopupRule &r)
{
    minijson::Value o = minijson::Value::object();
    o.set("id", r.id);
    o.set("name", r.name);
    o.set("enabled", r.enabled);
    o.set("process_names", writeStringArray(r.processNamesLower));
    o.set("exe_path_contains", writeStringArray(r.exePathContainsLower));
    o.set("class_names", writeStringArray(r.classNamesLower));
    o.set("class_name_contains", writeStringArray(r.classNameContainsLower));
    o.set("title_contains", writeStringArray(r.titleContainsLower));
    o.set("require_borderless_or_topmost", r.requireBorderlessOrTopMost);
    o.set("require_bottom_right", r.requireBottomRight);
    o.set("max_width", r.maxWidth);
    o.set("max_height", r.maxHeight);
    o.set("action", r.action);
    o.set("allow_terminate_dedicated", r.allowTerminateDedicated);
    return o;
}

bool ruleHasAnySelector(const PopupRule &r)
{
    return !r.processNamesLower.empty()
            || !r.exePathContainsLower.empty()
            || !r.classNamesLower.empty()
            || !r.classNameContainsLower.empty()
            || !r.titleContainsLower.empty();
}

bool matchesSingleRule(const PopupRule &r, const PopupWindowSnapshot &snap)
{
    if (!r.enabled || !ruleHasAnySelector(r)) {
        return false;
    }

    const std::string procLower = toLowerAscii(snap.processNameLower);
    const std::string pathLower = toLowerAscii(wideToUtf8(snap.exePath));
    const std::string clsLower = toLowerAscii(wideToUtf8(snap.className));
    const std::string titleLower = toLowerAscii(wideToUtf8(snap.title));

    // Standard Win32 dialog class #32770 is never allowed to match by class alone.
    if (clsLower == "#32770") {
        const bool hasNarrowing = !r.processNamesLower.empty()
                && (!r.titleContainsLower.empty() || !r.exePathContainsLower.empty());
        if (!hasNarrowing) {
            return false;
        }
    }

    if (!r.processNamesLower.empty()) {
        bool ok = false;
        for (const auto &p : r.processNamesLower) {
            if (procLower == p) { ok = true; break; }
        }
        if (!ok) return false;
    }

    if (!r.exePathContainsLower.empty()) {
        bool ok = false;
        for (const auto &sub : r.exePathContainsLower) {
            if (containsInsensitive(pathLower, sub)) { ok = true; break; }
        }
        if (!ok) return false;
    }

    if (!r.classNamesLower.empty()) {
        bool ok = false;
        for (const auto &c : r.classNamesLower) {
            if (clsLower == c) { ok = true; break; }
        }
        if (!ok) return false;
    }

    if (!r.classNameContainsLower.empty()) {
        bool ok = false;
        for (const auto &sub : r.classNameContainsLower) {
            if (containsInsensitive(clsLower, sub)) { ok = true; break; }
        }
        if (!ok) return false;
    }

    if (!r.titleContainsLower.empty()) {
        bool ok = false;
        for (const auto &sub : r.titleContainsLower) {
            if (containsInsensitive(titleLower, sub)) { ok = true; break; }
        }
        if (!ok) return false;
    }

    if (r.requireBorderlessOrTopMost && !(snap.isBorderless || snap.isTopMost || snap.isToolWindow)) {
        return false;
    }
    if (r.requireBottomRight && !snap.isBottomRightCorner) {
        return false;
    }
    if (r.maxWidth > 0 && snap.width() > r.maxWidth) {
        return false;
    }
    if (r.maxHeight > 0 && snap.height() > r.maxHeight) {
        return false;
    }

    return true;
}

} // namespace

FileDeleteWriteLock::~FileDeleteWriteLock()
{
    release();
}

bool FileDeleteWriteLock::acquire(const std::wstring &filePath)
{
    release();
    if (filePath.empty()) return false;
    // FILE_SHARE_READ ONLY (omitting FILE_SHARE_WRITE and FILE_SHARE_DELETE):
    // blocks DeleteFileW / MoveFileExW / CreateFileW(GENERIC_WRITE) from any external process
    // with ERROR_SHARING_VIOLATION while still allowing read access!
    HANDLE h = CreateFileW(
            filePath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    m_handle = h;
    m_path = filePath;
    return true;
}

void FileDeleteWriteLock::release()
{
    if (m_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(m_handle);
        m_handle = INVALID_HANDLE_VALUE;
    }
    m_path.clear();
}

bool FileDeleteWriteLock::isLocked() const
{
    return m_handle != INVALID_HANDLE_VALUE;
}

PopupEngine::~PopupEngine()
{
    m_userFileLock.release();
}

std::string PopupEngine::getEmbeddedBuiltInRulesJson()
{
    return std::string(reinterpret_cast<const char *>(kEmbeddedPopupRulesBytes),
            kEmbeddedPopupRulesSize);
}

bool PopupEngine::parseBuiltInRulesJson(const std::string &jsonText, std::vector<PopupRule> &outRules)
{
    outRules.clear();
    minijson::Value root;
    if (!minijson::parse(jsonText, root) || !root.isObject()) {
        return false;
    }
    const auto &arr = root.get("rules");
    if (!arr.isArray()) {
        return false;
    }
    for (const auto &item : arr.asArray()) {
        if (!item.isObject()) continue;
        PopupRule r = ruleFromJson(item, true);
        if (!r.id.empty() && ruleHasAnySelector(r)) {
            outRules.push_back(std::move(r));
        }
    }
    return !outRules.empty();
}

bool PopupEngine::init(const std::wstring &builtInRulesPath,
                       const std::wstring &userRulesPrimaryPath,
                       const std::wstring &userRulesMirrorPath,
                       const std::wstring &historyPath,
                       GuardGetRulesFn guardGet,
                       GuardSaveRulesFn guardSave)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_builtInRulesPath = builtInRulesPath;
    m_userRulesPrimaryPath = userRulesPrimaryPath;
    m_userRulesMirrorPath = userRulesMirrorPath;
    m_historyPath = historyPath;
    m_guardGet = std::move(guardGet);
    m_guardSave = std::move(guardSave);

    loadBuiltInRulesLocked();
    loadUserStateLocked();
    loadHistoryLocked();
    return !m_builtInRules.empty();
}

void PopupEngine::reloadAll()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    loadBuiltInRulesLocked();
    loadUserStateLocked();
}

bool PopupEngine::loadBuiltInRulesLocked()
{
    m_builtInRules.clear();
    m_usedEmbeddedFallback = false;

    std::string raw;
    if (!m_builtInRulesPath.empty() && readFileUtf8(m_builtInRulesPath, raw)) {
        if (parseBuiltInRulesJson(raw, m_builtInRules) && !m_builtInRules.empty()) {
            return true;
        }
    }

    // Layer 1 Anti-Tamper Fallback: disk rules/popup_rules.json missing or corrupted -> use .rdata baseline!
    m_usedEmbeddedFallback = true;
    return parseBuiltInRulesJson(getEmbeddedBuiltInRulesJson(), m_builtInRules);
}

bool PopupEngine::loadUserStateLocked()
{
    m_userFileLock.release();
    m_userRules.clear();
    m_disabledBuiltInIds.clear();
    m_allowRules.clear();
    m_recoveredFromMirror = false;
    m_syncedWithGuardSvc = false;

    // 1. Prefer authoritative SYSTEM-locked GuardSvc vault when available
    if (m_guardGet) {
        std::string svcJson, svcErr;
        if (m_guardGet(svcJson, svcErr) && !svcJson.empty()) {
            if (deserializeUserStateLocked(svcJson, false)) {
                m_syncedWithGuardSvc = true;
                // Keep local primary + mirror synchronized and locked
                if (!m_userRulesPrimaryPath.empty()) {
                    writeFileUtf8Atomic(m_userRulesPrimaryPath, serializeUserStateLocked());
                    m_userFileLock.acquire(m_userRulesPrimaryPath);
                }
                if (!m_userRulesMirrorPath.empty()) {
                    writeFileUtf8Atomic(m_userRulesMirrorPath, serializeUserStateLocked());
                }
                return true;
            }
        }
    }

    // 2. Local primary file (%LocalAppData%\ZeroPUP\popup_user_rules.json)
    std::string primaryRaw;
    bool loaded = false;
    if (!m_userRulesPrimaryPath.empty() && readFileUtf8(m_userRulesPrimaryPath, primaryRaw)) {
        loaded = deserializeUserStateLocked(primaryRaw, true);
    }

    // 3. Layer 4 Anti-Tamper Recovery: if primary was deleted/wiped/tampered offline, recover from mirror!
    if (!loaded && !m_userRulesMirrorPath.empty()) {
        std::string mirrorRaw;
        if (readFileUtf8(m_userRulesMirrorPath, mirrorRaw)
                && deserializeUserStateLocked(mirrorRaw, true)) {
            loaded = true;
            m_recoveredFromMirror = true;
            if (!m_userRulesPrimaryPath.empty()) {
                writeFileUtf8Atomic(m_userRulesPrimaryPath, serializeUserStateLocked());
            }
        }
    }

    // Ensure primary file exists and hold FILE_SHARE_READ anti-delete lock (Layer 3)
    if (!m_userRulesPrimaryPath.empty()) {
        std::error_code ec;
        if (!std::filesystem::exists(m_userRulesPrimaryPath, ec)) {
            writeFileUtf8Atomic(m_userRulesPrimaryPath, serializeUserStateLocked());
        }
        m_userFileLock.acquire(m_userRulesPrimaryPath);
    }
    if (!m_userRulesMirrorPath.empty()) {
        std::error_code ec;
        if (!std::filesystem::exists(m_userRulesMirrorPath, ec)) {
            writeFileUtf8Atomic(m_userRulesMirrorPath, serializeUserStateLocked());
        }
    }

    return loaded;
}

std::string PopupEngine::serializeUserStateLocked() const
{
    minijson::Value payload = minijson::Value::object();
    payload.set("version", 1);

    minijson::Value rulesArr = minijson::Value::array();
    for (const auto &r : m_userRules) {
        rulesArr.push(ruleToJson(r));
    }
    payload.set("user_rules", std::move(rulesArr));

    minijson::Value disArr = minijson::Value::array();
    for (const auto &id : m_disabledBuiltInIds) {
        disArr.push(id);
    }
    payload.set("disabled_builtin_ids", std::move(disArr));

    minijson::Value allowArr = minijson::Value::array();
    for (const auto &a : m_allowRules) {
        minijson::Value o = minijson::Value::object();
        o.set("id", a.id);
        o.set("process_name", a.processNameLower);
        o.set("class_name", a.classNameLower);
        o.set("note", a.note);
        o.set("created_at", a.createdAt);
        allowArr.push(std::move(o));
    }
    payload.set("allow_rules", std::move(allowArr));

    const std::string payloadDump = payload.dump();
    const std::string digest = sha256Bytes(
            reinterpret_cast<const uint8_t *>(payloadDump.data()), payloadDump.size());

    minijson::Value wrapper = minijson::Value::object();
    wrapper.set("schema", "zeropup_popup_user_state_v1");
    wrapper.set("sha256", digest);
    wrapper.set("payload", std::move(payload));
    return wrapper.dump();
}

bool PopupEngine::deserializeUserStateLocked(const std::string &jsonText, bool verifyIntegrityHash)
{
    minijson::Value root;
    if (!minijson::parse(jsonText, root) || !root.isObject()) {
        return false;
    }

    const minijson::Value *payloadPtr = &root;
    if (root.contains("payload") && root.get("payload").isObject()) {
        if (verifyIntegrityHash && root.contains("sha256")) {
            const std::string expectedHash = toLowerAscii(root.get("sha256").asString());
            const std::string pDump = root.get("payload").dump();
            const std::string actualHash = sha256Bytes(
                    reinterpret_cast<const uint8_t *>(pDump.data()), pDump.size());
            if (!expectedHash.empty() && expectedHash != actualHash) {
                return false;
            }
        }
        payloadPtr = &root.get("payload");
    }

    const minijson::Value &payload = *payloadPtr;
    if (!payload.contains("user_rules") && !payload.contains("allow_rules")
            && !payload.contains("disabled_builtin_ids")) {
        return false;
    }

    std::vector<PopupRule> userRules;
    if (payload.get("user_rules").isArray()) {
        for (const auto &item : payload.get("user_rules").asArray()) {
            if (!item.isObject()) continue;
            PopupRule r = ruleFromJson(item, false);
            if (!r.id.empty() && ruleHasAnySelector(r)) {
                userRules.push_back(std::move(r));
            }
        }
    }

    std::unordered_set<std::string> disabledBuiltIn;
    if (payload.get("disabled_builtin_ids").isArray()) {
        for (const auto &d : payload.get("disabled_builtin_ids").asArray()) {
            std::string id = d.asString();
            if (!id.empty()) disabledBuiltIn.insert(std::move(id));
        }
    }

    std::vector<PopupAllowRule> allows;
    if (payload.get("allow_rules").isArray()) {
        for (const auto &item : payload.get("allow_rules").asArray()) {
            if (!item.isObject()) continue;
            PopupAllowRule a;
            a.id = item.get("id").asString();
            a.processNameLower = toLowerAscii(item.get("process_name").asString());
            a.classNameLower = toLowerAscii(item.get("class_name").asString());
            a.note = item.get("note").asString();
            a.createdAt = item.get("created_at").asString();
            if (!a.processNameLower.empty() || !a.classNameLower.empty()) {
                allows.push_back(std::move(a));
            }
        }
    }

    m_userRules = std::move(userRules);
    m_disabledBuiltInIds = std::move(disabledBuiltIn);
    m_allowRules = std::move(allows);
    return true;
}

bool PopupEngine::saveUserStateLocked(std::string &outError)
{
    const std::string serialized = serializeUserStateLocked();

    // Release FILE_SHARE_READ lock only for the <2ms atomic write, then immediately re-acquire!
    m_userFileLock.release();

    bool localOk = true;
    if (!m_userRulesPrimaryPath.empty()) {
        if (!writeFileUtf8Atomic(m_userRulesPrimaryPath, serialized)) {
            localOk = false;
            outError = "Failed to write primary user rules file";
        }
        m_userFileLock.acquire(m_userRulesPrimaryPath);
    }
    if (!m_userRulesMirrorPath.empty()) {
        writeFileUtf8Atomic(m_userRulesMirrorPath, serialized);
    }

    if (m_guardSave) {
        std::string svcErr;
        if (m_guardSave(serialized, svcErr)) {
            m_syncedWithGuardSvc = true;
        }
    }
    return localOk;
}

void PopupEngine::loadHistoryLocked()
{
    m_history.clear();
    m_totalBlocked = 0;
    if (m_historyPath.empty()) return;
    std::string raw;
    if (!readFileUtf8(m_historyPath, raw)) return;
    minijson::Value root;
    if (!minijson::parse(raw, root) || !root.isObject()) return;
    m_totalBlocked = static_cast<uint64_t>(std::max<int64_t>(0, root.get("total_blocked").asInt64(0)));
    if (root.get("items").isArray()) {
        for (const auto &v : root.get("items").asArray()) {
            if (!v.isObject()) continue;
            PopupBlockRecord rec;
            rec.id = v.get("id").asString();
            rec.timestamp = v.get("timestamp").asString();
            rec.ruleId = v.get("rule_id").asString();
            rec.ruleName = v.get("rule_name").asString();
            rec.processName = v.get("process_name").asString();
            rec.exePath = utf8ToWide(v.get("exe_path").asString());
            rec.className = utf8ToWide(v.get("class_name").asString());
            rec.title = utf8ToWide(v.get("title").asString());
            rec.actionTaken = v.get("action_taken").asString();
            m_history.push_back(std::move(rec));
        }
    }
}

void PopupEngine::saveHistoryLocked() const
{
    if (m_historyPath.empty()) return;
    minijson::Value root = minijson::Value::object();
    root.set("version", 1);
    root.set("total_blocked", static_cast<int64_t>(m_totalBlocked));
    minijson::Value arr = minijson::Value::array();
    for (const auto &r : m_history) {
        minijson::Value o = minijson::Value::object();
        o.set("id", r.id);
        o.set("timestamp", r.timestamp);
        o.set("rule_id", r.ruleId);
        o.set("rule_name", r.ruleName);
        o.set("process_name", r.processName);
        o.set("exe_path", wideToUtf8(r.exePath));
        o.set("class_name", wideToUtf8(r.className));
        o.set("title", wideToUtf8(r.title));
        o.set("action_taken", r.actionTaken);
        arr.push(std::move(o));
    }
    root.set("items", std::move(arr));
    writeFileUtf8Atomic(m_historyPath, root.dump());
}

bool PopupEngine::isProtectedSystemWindow(const PopupWindowSnapshot &snap)
{
    static const std::unordered_set<std::string> kProtectedProcs = {
        "zeropuppopupblocker.exe",
        "zeropupui.exe",
        "zeropupguard.exe",
        "explorer.exe",
        "dwm.exe",
        "csrss.exe",
        "winlogon.exe",
        "wininit.exe",
        "lsass.exe",
        "services.exe",
        "taskmgr.exe",
        "sihost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "searchhost.exe",
        "searchapp.exe",
        "searchui.exe",
        "textinputhost.exe",
        "ctfmon.exe",
        "lockapp.exe",
        "consent.exe",
        "credentialuibroker.exe",
        "mstsc.exe",
        "conhost.exe",
        "windowsterminal.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "applicationframehost.exe"
    };

    const std::string proc = toLowerAscii(snap.processNameLower);
    if (kProtectedProcs.count(proc) > 0) {
        return true;
    }

    static const std::unordered_set<std::string> kProtectedClasses = {
        "shell_traywnd",
        "shell_secondarytraywnd",
        "progman",
        "workerw",
        "notifyiconoverflowwindow",
        "tasklistthumbnailwnd",
        "tooltips_class32",
        "ime",
        "msctfime ui",
        "combolbox",
        "#32768",
        "dv2controlhost",
        "windows.ui.core.corewindow"
    };

    const std::string cls = toLowerAscii(wideToUtf8(snap.className));
    if (kProtectedClasses.count(cls) > 0) {
        return true;
    }

    return false;
}

bool PopupEngine::isMainHostProcessNeverTerminate(const std::string &processNameLower)
{
    static const std::unordered_set<std::string> kHostProcs = {
        "wps.exe", "et.exe", "wpp.exe", "wpsoffice.exe",
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
        "360se.exe", "360chrome.exe", "qqbrowser.exe", "sogouexplorer.exe",
        "wechat.exe", "weixin.exe", "qq.exe", "tim.exe", "dingtalk.exe", "feishu.exe",
        "code.exe", "devenv.exe", "notepad.exe", "notepad++.exe",
        "sogoupy.ime", "sogoupy.exe", "chsime.exe"
    };
    return kHostProcs.count(toLowerAscii(processNameLower)) > 0;
}

std::optional<PopupMatchResult> PopupEngine::evaluate(const PopupWindowSnapshot &snap) const
{
    if (isProtectedSystemWindow(snap)) {
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    const std::string procLower = toLowerAscii(snap.processNameLower);
    const std::string clsLower = toLowerAscii(wideToUtf8(snap.className));

    // Check user allowlist first (1-click unblock)
    for (const auto &allow : m_allowRules) {
        const bool procMatch = allow.processNameLower.empty() || allow.processNameLower == procLower;
        const bool clsMatch = allow.classNameLower.empty() || allow.classNameLower == clsLower;
        if (procMatch && clsMatch) {
            return std::nullopt;
        }
    }

    // 1. User custom rules (highest priority)
    for (const auto &r : m_userRules) {
        if (matchesSingleRule(r, snap)) {
            return PopupMatchResult{ r, "Matched user popup rule: " + r.name };
        }
    }

    // 2. Built-in curated rules
    for (const auto &r : m_builtInRules) {
        if (m_disabledBuiltInIds.count(r.id) > 0) continue;
        if (matchesSingleRule(r, snap)) {
            return PopupMatchResult{ r, "Matched built-in popup rule: " + r.name };
        }
    }

    return std::nullopt;
}

PopupRule PopupEngine::buildUserRuleFromSnapshot(const PopupWindowSnapshot &snap,
                                                 const std::string &customName,
                                                 bool allowTerminateDedicated)
{
    PopupRule r;
    r.id = "USER.Popup." + std::to_string(GetTickCount64());
    const std::string proc = toLowerAscii(snap.processNameLower);
    const std::string cls = wideToUtf8(snap.className);
    const std::string title = wideToUtf8(snap.title);

    if (!customName.empty()) {
        r.name = customName;
    } else if (!title.empty()) {
        r.name = proc + " (" + title.substr(0, 32) + ")";
    } else {
        r.name = proc + " [" + cls + "]";
    }
    r.enabled = true;
    r.builtIn = false;
    if (!proc.empty()) {
        r.processNamesLower.push_back(proc);
    }
    if (!cls.empty()) {
        r.classNamesLower.push_back(toLowerAscii(cls));
    }
    // If the picked window is a generic #32770 dialog, narrow by title so other dialogs are safe
    if (toLowerAscii(cls) == "#32770" && !title.empty()) {
        r.titleContainsLower.push_back(toLowerAscii(title));
    }
    // Cap max dimensions slightly above picked popup to avoid accidentally hitting a huge main app window
    if (snap.width() > 0 && snap.height() > 0 && snap.width() < 1000 && snap.height() < 800) {
        r.maxWidth = snap.width() + 120;
        r.maxHeight = snap.height() + 120;
    }
    r.action = "close";
    r.allowTerminateDedicated = allowTerminateDedicated && !isMainHostProcessNeverTerminate(proc);
    return r;
}

bool PopupEngine::addUserRule(PopupRule rule, std::string &outError)
{
    if (!ruleHasAnySelector(rule)) {
        outError = "规则至少需要指定进程名、路径、窗口类名或标题中的一项";
        return false;
    }
    if (rule.id.empty()) {
        rule.id = "USER.Popup." + std::to_string(GetTickCount64()) + "." + std::to_string(m_seq++);
    }
    rule.builtIn = false;
    if (rule.name.empty()) {
        rule.name = rule.id;
    }
    for (auto &p : rule.processNamesLower) p = toLowerAscii(p);
    for (auto &p : rule.exePathContainsLower) p = toLowerAscii(p);
    for (auto &c : rule.classNamesLower) c = toLowerAscii(c);
    for (auto &c : rule.classNameContainsLower) c = toLowerAscii(c);
    for (auto &t : rule.titleContainsLower) t = toLowerAscii(t);

    // Safety guardrail: never allow hard termination of major user host apps
    for (const auto &p : rule.processNamesLower) {
        if (isMainHostProcessNeverTerminate(p)) {
            rule.allowTerminateDedicated = false;
            if (rule.action == "terminate") rule.action = "close";
        }
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    // Avoid exact duplicate custom rules
    for (auto &existing : m_userRules) {
        if (existing.processNamesLower == rule.processNamesLower
                && existing.classNamesLower == rule.classNamesLower
                && existing.titleContainsLower == rule.titleContainsLower
                && existing.exePathContainsLower == rule.exePathContainsLower) {
            existing.enabled = true;
            existing.name = rule.name;
            existing.allowTerminateDedicated = rule.allowTerminateDedicated;
            return saveUserStateLocked(outError);
        }
    }
    m_userRules.push_back(std::move(rule));
    return saveUserStateLocked(outError);
}

bool PopupEngine::removeUserRule(const std::string &ruleId)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = std::remove_if(m_userRules.begin(), m_userRules.end(),
            [&](const PopupRule &r) { return r.id == ruleId; });
    if (it == m_userRules.end()) return false;
    m_userRules.erase(it, m_userRules.end());
    std::string err;
    saveUserStateLocked(err);
    return true;
}

bool PopupEngine::setRuleEnabled(const std::string &ruleId, bool enabled)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    bool changed = false;
    for (auto &r : m_userRules) {
        if (r.id == ruleId) {
            r.enabled = enabled;
            changed = true;
            break;
        }
    }
    if (!changed) {
        for (const auto &r : m_builtInRules) {
            if (r.id == ruleId) {
                if (enabled) m_disabledBuiltInIds.erase(ruleId);
                else m_disabledBuiltInIds.insert(ruleId);
                changed = true;
                break;
            }
        }
    }
    if (changed) {
        std::string err;
        saveUserStateLocked(err);
    }
    return changed;
}

bool PopupEngine::addAllowRule(const std::string &processNameLower,
                               const std::string &classNameLower,
                               const std::string &note)
{
    const std::string p = toLowerAscii(processNameLower);
    const std::string c = toLowerAscii(classNameLower);
    if (p.empty() && c.empty()) return false;

    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &a : m_allowRules) {
        if (a.processNameLower == p && a.classNameLower == c) {
            return true;
        }
    }
    PopupAllowRule a;
    a.id = "ALW." + std::to_string(GetTickCount64()) + "." + std::to_string(m_seq++);
    a.processNameLower = p;
    a.classNameLower = c;
    a.note = note;
    a.createdAt = currentTimestamp();
    m_allowRules.push_back(std::move(a));
    std::string err;
    return saveUserStateLocked(err);
}

bool PopupEngine::removeAllowRule(const std::string &allowId)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = std::remove_if(m_allowRules.begin(), m_allowRules.end(),
            [&](const PopupAllowRule &a) { return a.id == allowId; });
    if (it == m_allowRules.end()) return false;
    m_allowRules.erase(it, m_allowRules.end());
    std::string err;
    saveUserStateLocked(err);
    return true;
}

std::string PopupEngine::exportUserRulesJson() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return serializeUserStateLocked();
}

bool PopupEngine::importUserRulesJson(const std::string &jsonText, int &outImportedCount, std::string &outError)
{
    outImportedCount = 0;
    minijson::Value root;
    if (!minijson::parse(jsonText, root) || !root.isObject()) {
        outError = "JSON 格式无效";
        return false;
    }

    const minijson::Value *arrPtr = nullptr;
    if (root.contains("payload") && root.get("payload").get("user_rules").isArray()) {
        arrPtr = &root.get("payload").get("user_rules");
    } else if (root.get("user_rules").isArray()) {
        arrPtr = &root.get("user_rules");
    } else if (root.get("rules").isArray()) {
        arrPtr = &root.get("rules");
    }
    if (!arrPtr) {
        outError = "文件中未找到 user_rules 或 rules 数组";
        return false;
    }

    std::vector<PopupRule> imported;
    for (const auto &item : arrPtr->asArray()) {
        if (!item.isObject()) continue;
        PopupRule r = ruleFromJson(item, false);
        if (!ruleHasAnySelector(r)) continue;
        if (r.id.empty() || !r.id.starts_with("USER.")) {
            r.id = "USER.Import." + std::to_string(GetTickCount64()) + "." + std::to_string(m_seq++);
        }
        imported.push_back(std::move(r));
    }
    if (imported.empty()) {
        outError = "未解析到有效的自定义弹窗规则";
        return false;
    }

    for (auto &r : imported) {
        std::string addErr;
        if (addUserRule(std::move(r), addErr)) {
            ++outImportedCount;
        }
    }
    return outImportedCount > 0;
}

void PopupEngine::recordBlocked(const PopupWindowSnapshot &snap,
                                const PopupRule &rule,
                                const std::string &actionTaken)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    ++m_totalBlocked;
    PopupBlockRecord rec;
    rec.id = "BLK." + std::to_string(GetTickCount64()) + "." + std::to_string(m_seq++);
    rec.timestamp = currentTimestamp();
    rec.ruleId = rule.id;
    rec.ruleName = rule.name;
    rec.processName = snap.processNameLower;
    rec.exePath = snap.exePath;
    rec.className = snap.className;
    rec.title = snap.title;
    rec.actionTaken = actionTaken;
    m_history.insert(m_history.begin(), std::move(rec));
    if (m_history.size() > 200) {
        m_history.resize(200);
    }
    saveHistoryLocked();
}

void PopupEngine::clearHistory()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_history.clear();
    saveHistoryLocked();
}

void PopupEngine::recordRecentFloatingCandidate(const PopupWindowSnapshot &snap)
{
    if (isProtectedSystemWindow(snap)) return;
    if (snap.width() <= 30 || snap.height() <= 30) return;
    // Focus on floating / corner / borderless / medium-small popup-like windows
    const bool looksLikePopup = snap.isBottomRightCorner || snap.isTopMost || snap.isBorderless
            || snap.isToolWindow || (snap.width() <= 920 && snap.height() <= 680);
    if (!looksLikePopup) return;

    std::lock_guard<std::mutex> lock(m_mutex);
    // Deduplicate recent identical (process, class, title) entries
    for (auto it = m_recentCandidates.begin(); it != m_recentCandidates.end(); ++it) {
        if (it->processNameLower == snap.processNameLower
                && toLowerWide(it->className) == toLowerWide(snap.className)
                && it->title == snap.title) {
            m_recentCandidates.erase(it);
            break;
        }
    }
    m_recentCandidates.push_front(snap);
    if (m_recentCandidates.size() > 50) {
        m_recentCandidates.pop_back();
    }
}

bool PopupEngine::verifyAndHealLocalFiles()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    bool healed = false;
    if (!m_userRulesPrimaryPath.empty()) {
        std::error_code ec;
        const bool exists = std::filesystem::exists(m_userRulesPrimaryPath, ec);
        const auto sz = exists ? std::filesystem::file_size(m_userRulesPrimaryPath, ec) : 0;
        if (!exists || sz < 20) {
            std::string err;
            saveUserStateLocked(err);
            healed = true;
        } else if (!m_userFileLock.isLocked()) {
            m_userFileLock.acquire(m_userRulesPrimaryPath);
        }
    }
    if (!m_userRulesMirrorPath.empty()) {
        std::error_code ec;
        if (!std::filesystem::exists(m_userRulesMirrorPath, ec)) {
            writeFileUtf8Atomic(m_userRulesMirrorPath, serializeUserStateLocked());
            healed = true;
        }
    }
    return healed;
}

std::vector<PopupRule> PopupEngine::allRules() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<PopupRule> out;
    out.reserve(m_userRules.size() + m_builtInRules.size());
    for (const auto &r : m_userRules) {
        out.push_back(r);
    }
    for (auto r : m_builtInRules) {
        r.enabled = (m_disabledBuiltInIds.count(r.id) == 0);
        out.push_back(std::move(r));
    }
    return out;
}

std::vector<PopupAllowRule> PopupEngine::allowRules() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_allowRules;
}

std::vector<PopupBlockRecord> PopupEngine::history() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_history;
}

std::vector<PopupWindowSnapshot> PopupEngine::recentFloatingCandidates() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return std::vector<PopupWindowSnapshot>(m_recentCandidates.begin(), m_recentCandidates.end());
}

uint64_t PopupEngine::totalBlockedCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_totalBlocked;
}

bool PopupEngine::usedEmbeddedFallback() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_usedEmbeddedFallback;
}

bool PopupEngine::recoveredFromMirror() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_recoveredFromMirror;
}

bool PopupEngine::syncedWithGuardSvc() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_syncedWithGuardSvc;
}

bool PopupEngine::isUserFileLocked() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_userFileLock.isLocked();
}

} // namespace zeropup
