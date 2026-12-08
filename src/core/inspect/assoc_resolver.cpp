#include "core/inspect/assoc_resolver.h"
#include "common/paths.h"

#include <windows.h>
#include <lm.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace zeropup {

namespace {

bool readRegSz(HKEY root, const std::wstring &subKey, const wchar_t *valName, std::wstring &out)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = 0;
    bool ok = false;
    if (RegQueryValueExW(hKey, valName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS
            && (type == REG_SZ || type == REG_EXPAND_SZ) && cb > 0 && cb <= 16384) {
        std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
        if (RegQueryValueExW(hKey, valName, nullptr, &type,
                    reinterpret_cast<LPBYTE>(buf.data()), &cb) == ERROR_SUCCESS) {
            buf.resize(cb / sizeof(wchar_t));
            while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
            out = std::move(buf);
            ok = !out.empty();
        }
    }
    RegCloseKey(hKey);
    return ok;
}

bool regKeyExists(HKEY root, const std::wstring &subKey)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

std::string trimWhitespace(std::string s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.erase(s.begin());
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    return s;
}

std::wstring tryQueryClassValue(const std::wstring &sid, const std::wstring &relSubKey, const wchar_t *valName)
{
    std::wstring out;
    if (!sid.empty()) {
        if (readRegSz(HKEY_USERS, sid + L"_Classes\\" + relSubKey, valName, out)) {
            return out;
        }
        if (readRegSz(HKEY_USERS, sid + L"\\Software\\Classes\\" + relSubKey, valName, out)) {
            return out;
        }
    } else {
        if (readRegSz(HKEY_CURRENT_USER, L"Software\\Classes\\" + relSubKey, valName, out)) {
            return out;
        }
    }
    if (readRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\" + relSubKey, valName, out)) {
        return out;
    }
    return {};
}

bool classKeyExists(const std::wstring &sid, const std::wstring &relSubKey)
{
    if (!sid.empty()) {
        if (regKeyExists(HKEY_USERS, sid + L"_Classes\\" + relSubKey)) return true;
        if (regKeyExists(HKEY_USERS, sid + L"\\Software\\Classes\\" + relSubKey)) return true;
    } else {
        if (regKeyExists(HKEY_CURRENT_USER, L"Software\\Classes\\" + relSubKey)) return true;
    }
    return regKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\" + relSubKey);
}

} // namespace

const std::vector<WatchedAssocEntry> &watchedDefaultAppAssociations()
{
    static const std::vector<WatchedAssocEntry> kAssocs = {
        // 1. Browser / Web (4)
        { L"http",  L"browser",  true  },
        { L"https", L"browser",  true  },
        { L".html", L"browser",  false },
        { L".htm",  L"browser",  false },

        // 2. Image Viewer (8)
        { L".jpg",  L"image",    false },
        { L".jpeg", L"image",    false },
        { L".png",  L"image",    false },
        { L".bmp",  L"image",    false },
        { L".gif",  L"image",    false },
        { L".webp", L"image",    false },
        { L".heic", L"image",    false },
        { L".tif",  L"image",    false },

        // 3. Video / Audio Player (8)
        { L".mp4",  L"media",    false },
        { L".mkv",  L"media",    false },
        { L".avi",  L"media",    false },
        { L".mov",  L"media",    false },
        { L".wmv",  L"media",    false },
        { L".flv",  L"media",    false },
        { L".mp3",  L"media",    false },
        { L".flac", L"media",    false },

        // 4. PDF / Office Document (4)
        { L".pdf",  L"document", false },
        { L".ofd",  L"document", false },
        { L".docx", L"document", false },
        { L".xlsx", L"document", false },

        // 5. Archive / Compression (3)
        { L".zip",  L"archive",  false },
        { L".rar",  L"archive",  false },
        { L".7z",   L"archive",  false },
    };
    return kAssocs;
}

std::string assocCategoryFromLabel(const std::wstring &label)
{
    const std::wstring low = toLowerWide(label);
    for (const auto &entry : watchedDefaultAppAssociations()) {
        if (low == toLowerWide(entry.label)) {
            return wideToUtf8(entry.category);
        }
    }
    return "other";
}

std::string assocCategoryDisplayName(const std::string &category)
{
    if (category == "browser")  return "Browser / Web";
    if (category == "image")    return "Image Viewer";
    if (category == "media")    return "Video & Audio";
    if (category == "document") return "PDF & Office";
    if (category == "archive")  return "Archive";
    return "Default App";
}

ProgIdResolution resolveProgIdForSid(const std::wstring &sid, const std::wstring &progId)
{
    ProgIdResolution res;
    if (progId.empty()) return res;

    std::wstring current = progId;
    // Follow CurVer indirection (max 2 hops to prevent cycles)
    for (int hop = 0; hop < 2; ++hop) {
        std::wstring next = tryQueryClassValue(sid, current + L"\\CurVer", L"");
        if (next.empty() || toLowerWide(next) == toLowerWide(current)) {
            break;
        }
        current = std::move(next);
    }
    res.resolvedProgId = current;

    const std::wstring lowProg = toLowerWide(current);
    // Recognize Windows 10/11 UWP / MSIX AppX* ProgIds and modern Store app activators
    if (lowProg.starts_with(L"appx")) {
        res.isUwpApp = true;
        res.resolved = true;
    }

    // Check Application\AppUserModelID or DelegateExecute pointing to WindowsApps / UWP shell
    std::wstring aumid = tryQueryClassValue(sid, current + L"\\Application", L"AppUserModelID");
    if (!aumid.empty() && aumid.find(L'!') != std::wstring::npos) {
        // Modern Packaged/UWP AppUserModelID format: PackageFamilyName!AppId
        if (res.isUwpApp || !classKeyExists(sid, current + L"\\shell\\open\\command")) {
            res.isUwpApp = true;
            res.resolved = true;
        }
    }

    // Look up shell\open\command (and fallback shell\play\command or shell\view\command)
    std::wstring cmd = tryQueryClassValue(sid, current + L"\\shell\\open\\command", L"");
    if (cmd.empty()) {
        cmd = tryQueryClassValue(sid, current + L"\\shell\\view\\command", L"");
    }
    if (cmd.empty()) {
        cmd = tryQueryClassValue(sid, current + L"\\shell\\play\\command", L"");
    }

    if (!cmd.empty()) {
        res.openCommand = cmd;
        std::wstring exe = normalizeNtDevicePath(extractExecutableFromCommandLine(cmd));
        if (!exe.empty()) {
            std::wstring exeLow = toLowerWide(exe);
            if (exeLow.find(L"\\windowsapps\\") != std::wstring::npos) {
                res.isUwpApp = true;
            }
            res.executablePath = std::move(exe);
            res.resolved = true;
        }
    } else if (!res.isUwpApp) {
        // Some Store apps register DelegateExecute without a literal command string
        std::wstring delExec = tryQueryClassValue(sid, current + L"\\shell\\open\\command", L"DelegateExecute");
        if (!delExec.empty()) {
            res.isUwpApp = true;
            res.resolved = true;
        }
    }

    return res;
}

UrlShortcutInfo parseUrlShortcutContent(const std::string &utf8Content)
{
    UrlShortcutInfo info;
    if (utf8Content.empty()) return info;

    std::istringstream iss(utf8Content);
    std::string line;
    bool inSection = false;
    while (std::getline(iss, line)) {
        std::string t = trimWhitespace(line);
        if (t.empty() || t[0] == ';' || t[0] == '#') continue;
        if (t.front() == '[' && t.back() == ']') {
            std::string sec = toLowerAscii(t);
            inSection = (sec == "[internetshortcut]");
            continue;
        }
        if (!inSection) continue;

        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = toLowerAscii(trimWhitespace(t.substr(0, eq)));
        std::string val = trimWhitespace(t.substr(eq + 1));
        if (key == "url" && !val.empty()) {
            info.url = utf8ToWide(val);
            info.valid = true;
        } else if (key == "iconfile" && !val.empty()) {
            info.iconFile = utf8ToWide(val);
        }
    }
    return info;
}

UrlShortcutInfo inspectUrlShortcut(const std::wstring &urlFilePath)
{
    UrlShortcutInfo info;
    std::error_code ec;
    if (urlFilePath.empty() || !std::filesystem::is_regular_file(urlFilePath, ec)) {
        return info;
    }
    const auto fsz = std::filesystem::file_size(urlFilePath, ec);
    if (ec || fsz == 0 || fsz > 65536ULL) {
        return info;
    }

    std::ifstream in(std::filesystem::path(urlFilePath), std::ios::binary);
    if (!in) return info;
    std::string raw(static_cast<size_t>(fsz), '\0');
    in.read(raw.data(), static_cast<std::streamsize>(fsz));
    if (!in && in.gcount() <= 0) return info;

    // Handle UTF-16LE BOM (0xFF 0xFE)
    if (raw.size() >= 2 && static_cast<unsigned char>(raw[0]) == 0xFF
            && static_cast<unsigned char>(raw[1]) == 0xFE) {
        const size_t wcharCount = (raw.size() - 2) / sizeof(wchar_t);
        std::wstring wcontent(wcharCount, L'\0');
        memcpy(wcontent.data(), raw.data() + 2, wcharCount * sizeof(wchar_t));
        return parseUrlShortcutContent(wideToUtf8(wcontent));
    }

    // Strip UTF-8 BOM if present
    if (raw.size() >= 3 && static_cast<unsigned char>(raw[0]) == 0xEF
            && static_cast<unsigned char>(raw[1]) == 0xBB
            && static_cast<unsigned char>(raw[2]) == 0xBF) {
        raw.erase(0, 3);
    }

    return parseUrlShortcutContent(raw);
}

bool isDomainJoinedMachine()
{
    LPWSTR nameBuf = nullptr;
    NETSETUP_JOIN_STATUS status = NetSetupUnknownStatus;
    NET_API_STATUS rc = NetGetJoinInformation(nullptr, &nameBuf, &status);
    if (nameBuf) {
        NetApiBufferFree(nameBuf);
    }
    return (rc == NERR_Success && status == NetSetupDomainName);
}

std::wstring resolveClsidBackingPath(const std::wstring &sid, const std::wstring &clsid,
        std::wstring *outRawCommand)
{
    if (clsid.empty()) return {};

    const std::wstring candidates[] = {
        L"CLSID\\" + clsid + L"\\shell\\open\\command",
        L"CLSID\\" + clsid + L"\\LocalServer32",
        L"CLSID\\" + clsid + L"\\InprocServer32",
    };
    for (const auto &rel : candidates) {
        std::wstring raw = tryQueryClassValue(sid, rel, L"");
        if (!raw.empty()) {
            if (outRawCommand) *outRawCommand = raw;
            std::wstring exe = normalizeNtDevicePath(extractExecutableFromCommandLine(raw));
            if (!exe.empty()) {
                return exe;
            }
        }
    }
    return {};
}

} // namespace zeropup
