#include "common/paths.h"

#include <windows.h>
#include <shlobj.h>
#include <wtsapi32.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace zeropup {

namespace {

std::wstring queryKnownFolder(REFKNOWNFOLDERID id, HANDLE hToken)
{
    PWSTR p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, hToken, &p)) && p) {
        std::wstring out(p);
        CoTaskMemFree(p);
        return out;
    }
    return {};
}

UserProfileFolders collectFoldersForToken(HANDLE hToken)
{
    UserProfileFolders f;
    f.downloads = queryKnownFolder(FOLDERID_Downloads, hToken);
    f.desktop = queryKnownFolder(FOLDERID_Desktop, hToken);
    f.startup = queryKnownFolder(FOLDERID_Startup, hToken);
    f.startMenuPrograms = queryKnownFolder(FOLDERID_Programs, hToken);

    std::wstring localAppData = queryKnownFolder(FOLDERID_LocalAppData, hToken);
    if (!localAppData.empty()) {
        std::filesystem::path tmp = std::filesystem::path(localAppData) / L"Temp";
        std::error_code ec;
        if (std::filesystem::exists(tmp, ec)) {
            f.localTemp = tmp.wstring();
        }
    }

    std::wstring roamingAppData = queryKnownFolder(FOLDERID_RoamingAppData, hToken);
    if (!roamingAppData.empty()) {
        std::filesystem::path tb = std::filesystem::path(roamingAppData)
                / L"Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar";
        std::error_code ec;
        if (std::filesystem::exists(tb, ec)) {
            f.taskbarPinned = tb.wstring();
        }
    }
    return f;
}

bool isSystemProfilePath(const std::wstring &p)
{
    std::wstring low = toLowerWide(p);
    return low.find(L"\\system32\\config\\systemprofile") != std::wstring::npos
            || low.find(L"\\syswow64\\config\\systemprofile") != std::wstring::npos;
}

} // namespace

std::wstring utf8ToWide(const std::string &utf8)
{
    if (utf8.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
    return out;
}

std::string wideToUtf8(const std::wstring &wide)
{
    if (wide.empty()) return {};
    int len = WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string toLowerAscii(std::string s)
{
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::wstring toLowerWide(std::wstring s)
{
    for (wchar_t &c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

std::wstring getExecutableDir()
{
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0) return L".";
    return std::filesystem::path(buf).parent_path().wstring();
}

std::wstring getDataDir()
{
    // Allow isolated override for automated tests / CI sandboxes
    wchar_t envBuf[MAX_PATH * 2] = {};
    DWORD envLen = GetEnvironmentVariableW(L"ZEROPUP_DATA_DIR", envBuf, MAX_PATH * 2);
    if (envLen > 0 && envLen < MAX_PATH * 2) {
        std::filesystem::path p(envBuf);
        std::error_code ec;
        std::filesystem::create_directories(p, ec);
        return p.wstring();
    }

    std::wstring progData = queryKnownFolder(FOLDERID_ProgramData, nullptr);
    std::filesystem::path dir = progData.empty()
            ? (std::filesystem::path(getExecutableDir()) / L"Data")
            : (std::filesystem::path(progData) / L"ZeroPUP");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir.wstring();
}

std::wstring getRulesDir()
{
    std::filesystem::path nextToExe = std::filesystem::path(getExecutableDir()) / L"rules";
    std::error_code ec;
    if (std::filesystem::exists(nextToExe, ec)) {
        return nextToExe.wstring();
    }
    std::filesystem::path cwdRules = std::filesystem::current_path(ec) / L"rules";
    if (std::filesystem::exists(cwdRules, ec)) {
        return cwdRules.wstring();
    }
    return nextToExe.wstring();
}

bool isRunningFromProgramFiles()
{
    std::wstring exeDirLow = toLowerWide(normalizePath(getExecutableDir()));
    std::wstring pf = toLowerWide(normalizePath(queryKnownFolder(FOLDERID_ProgramFiles, nullptr)));
    std::wstring pf86 = toLowerWide(normalizePath(queryKnownFolder(FOLDERID_ProgramFilesX86, nullptr)));
    if (!pf.empty() && exeDirLow.starts_with(pf + L"\\")) return true;
    if (!pf86.empty() && exeDirLow.starts_with(pf86 + L"\\")) return true;
    return false;
}

std::wstring expandEnvVars(const std::wstring &path)
{
    if (path.find(L'%') == std::wstring::npos) return path;
    DWORD needed = ExpandEnvironmentStringsW(path.c_str(), nullptr, 0);
    if (needed == 0) return path;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(path.c_str(), out.data(), needed);
    if (written == 0) return path;
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

std::wstring normalizePath(const std::wstring &path)
{
    std::wstring p = expandEnvVars(path);
    while (!p.empty() && (p.front() == L' ' || p.front() == L'"')) p.erase(p.begin());
    while (!p.empty() && (p.back() == L' ' || p.back() == L'"')) p.pop_back();
    std::replace(p.begin(), p.end(), L'/', L'\\');
    return p;
}

std::wstring extractExecutableFromCommandLine(const std::wstring &cmdLine)
{
    std::wstring s = expandEnvVars(cmdLine);
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t')) ++start;
    if (start >= s.size()) return {};

    if (s[start] == L'"') {
        size_t endQuote = s.find(L'"', start + 1);
        if (endQuote != std::wstring::npos) {
            return normalizePath(s.substr(start + 1, endQuote - start - 1));
        }
        return normalizePath(s.substr(start + 1));
    }

    std::wstring lower = toLowerWide(s);
    static constexpr const wchar_t *kExts[] = { L".exe", L".dll", L".bat", L".cmd", L".msi", L".ps1", L".vbs", L".scr" };
    for (const wchar_t *ext : kExts) {
        size_t pos = lower.find(ext, start);
        if (pos != std::wstring::npos) {
            size_t endPos = pos + wcslen(ext);
            if (endPos == s.size() || s[endPos] == L' ' || s[endPos] == L'\t' || s[endPos] == L',') {
                return normalizePath(s.substr(start, endPos - start));
            }
        }
    }

    size_t space = s.find_first_of(L" \t", start);
    if (space == std::wstring::npos) return normalizePath(s.substr(start));
    return normalizePath(s.substr(start, space - start));
}

namespace {

std::wstring getWindowsDirPath()
{
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return L"C:\\Windows";
    }
    std::wstring dir(buf, len);
    while (!dir.empty() && dir.back() == L'\\') dir.pop_back();
    return dir;
}

} // namespace

std::wstring normalizeNtDevicePath(const std::wstring &ntPath)
{
    std::wstring p = normalizePath(ntPath);
    if (p.empty()) return {};

    // Strip NT Win32 prefix \??\ or \\?\ (preserving drive letter)
    if (p.starts_with(L"\\??\\") || p.starts_with(L"\\\\?\\")) {
        p = p.substr(4);
    }

    std::wstring low = toLowerWide(p);
    if (low.starts_with(L"\\systemroot\\")) {
        return getWindowsDirPath() + p.substr(11);
    }
    if (low == L"\\systemroot") {
        return getWindowsDirPath();
    }

    // Resolve \Device\HarddiskVolumeX\... via QueryDosDeviceW drive mappings
    if (low.starts_with(L"\\device\\")) {
        wchar_t drives[512] = {};
        DWORD len = GetLogicalDriveStringsW(511, drives);
        std::wstring bestPrefix;
        std::wstring bestDrive;
        for (const wchar_t *d = drives; d < drives + len && *d != L'\0'; d += wcslen(d) + 1) {
            wchar_t driveName[3] = { d[0], L':', L'\0' };
            wchar_t devPath[MAX_PATH * 2] = {};
            if (QueryDosDeviceW(driveName, devPath, MAX_PATH * 2) > 0) {
                std::wstring devLow = toLowerWide(devPath);
                if (!devLow.empty() && low.starts_with(devLow)
                        && (low.size() == devLow.size() || low[devLow.size()] == L'\\')) {
                    if (devLow.size() > bestPrefix.size()) {
                        bestPrefix = devLow;
                        bestDrive = driveName;
                    }
                }
            }
        }
        if (!bestPrefix.empty()) {
            return bestDrive + p.substr(bestPrefix.size());
        }
    }

    return p;
}

std::wstring resolveKernelDriverPath(
        const std::wstring &rawImagePath, const std::wstring &serviceName, uint32_t serviceType)
{
    const bool isDriverType = (serviceType == 0x00000001u || serviceType == 0x00000002u);
    const std::wstring winDir = getWindowsDirPath();

    std::wstring p = normalizeNtDevicePath(rawImagePath);
    if (p.empty()) {
        if (isDriverType && !serviceName.empty()) {
            return winDir + L"\\System32\\drivers\\" + serviceName + L".sys";
        }
        return {};
    }

    // If absolute Win32 drive path (e.g. C:\...) or UNC path (\\server\...)
    const bool isAbsolute = (p.size() >= 3 && p[1] == L':' && p[2] == L'\\') || p.starts_with(L"\\\\");
    if (!isAbsolute) {
        while (!p.empty() && p.front() == L'\\') p.erase(p.begin());
        std::wstring low = toLowerWide(p);
        if (low.starts_with(L"system32\\") || low.starts_with(L"syswow64\\")) {
            p = winDir + L"\\" + p;
        } else if (low.starts_with(L"drivers\\")) {
            p = winDir + L"\\System32\\" + p;
        } else if (p.find(L'\\') == std::wstring::npos) {
            p = winDir + L"\\System32\\drivers\\" + p;
        } else {
            p = winDir + L"\\" + p;
        }
    }

    // Append missing .sys extension for kernel/FS drivers when absent
    if (isDriverType) {
        std::filesystem::path fp(p);
        if (!fp.has_extension()) {
            p += L".sys";
        }
    }
    return p;
}

bool isUnderWindowsSystemDir(const std::wstring &win32Path)
{
    if (win32Path.empty()) return false;
    std::wstring low = toLowerWide(normalizeNtDevicePath(win32Path));
    std::wstring winLow = toLowerWide(getWindowsDirPath());
    return low.starts_with(winLow + L"\\system32\\")
            || low.starts_with(winLow + L"\\syswow64\\");
}

std::vector<UserProfileFolders> enumerateActiveUserFolders()
{
    std::vector<UserProfileFolders> result;
    std::unordered_set<std::wstring> seenDesktops;

    auto pushIfValid = [&](UserProfileFolders f) {
        if (f.desktop.empty() && f.downloads.empty()) return;
        if (!f.desktop.empty() && isSystemProfilePath(f.desktop)) return;
        std::wstring key = toLowerWide(!f.desktop.empty() ? f.desktop : f.downloads);
        if (seenDesktops.insert(key).second) {
            result.push_back(std::move(f));
        }
    };

    // 1. Session-0 LocalSystem path: enumerate active/disconnected interactive sessions via WTSQueryUserToken
    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD sessionCount = 0;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &sessionCount)) {
        for (DWORD i = 0; i < sessionCount; ++i) {
            if (sessions[i].SessionId == 0) continue;
            if (sessions[i].State != WTSActive && sessions[i].State != WTSDisconnected) continue;

            HANDLE hToken = nullptr;
            if (WTSQueryUserToken(sessions[i].SessionId, &hToken) && hToken) {
                pushIfValid(collectFoldersForToken(hToken));
                CloseHandle(hToken);
            }
        }
        WTSFreeMemory(sessions);
    }

    // 2. Fallback for non-LocalSystem execution (CLI scan / unit tests running inside user session)
    if (result.empty()) {
        auto current = collectFoldersForToken(nullptr);
        if (current.localTemp.empty()) {
            wchar_t tmpBuf[MAX_PATH] = {};
            DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
            if (tmpLen > 0) {
                std::wstring tmp(tmpBuf, tmpLen);
                while (!tmp.empty() && tmp.back() == L'\\') tmp.pop_back();
                current.localTemp = std::move(tmp);
            }
        }
        pushIfValid(std::move(current));
    }

    return result;
}

std::vector<std::wstring> getDefaultMonitorDirs()
{
    std::vector<std::wstring> dirs;
    std::unordered_set<std::wstring> seen;

    auto addIfExists = [&](const std::wstring &p) {
        if (p.empty()) return;
        std::error_code ec;
        if (std::filesystem::exists(p, ec)) {
            if (seen.insert(toLowerWide(p)).second) {
                dirs.push_back(p);
            }
        }
    };

    for (const auto &u : enumerateActiveUserFolders()) {
        addIfExists(u.downloads);
        addIfExists(u.desktop);
        addIfExists(u.localTemp);
    }
    return dirs;
}

bool readFileUtf8(const std::wstring &filePath, std::string &out)
{
    std::ifstream ifs(std::filesystem::path(filePath), std::ios::binary);
    if (!ifs) return false;
    out.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (out.size() >= 3 && static_cast<unsigned char>(out[0]) == 0xEF
            && static_cast<unsigned char>(out[1]) == 0xBB
            && static_cast<unsigned char>(out[2]) == 0xBF) {
        out.erase(0, 3);
    }
    return true;
}

bool writeFileUtf8Atomic(const std::wstring &filePath, const std::string &content)
{
    std::filesystem::path target(filePath);
    std::error_code ec;
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
    }
    std::filesystem::path tmp = target;
    tmp += L".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) return false;
    }
    if (!MoveFileExW(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

std::string currentTimestamp()
{
    SYSTEMTIME st {};
    GetLocalTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

} // namespace zeropup
