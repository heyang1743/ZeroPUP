#include "common/paths.h"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>

namespace zeropup {

std::wstring utf8ToWide(const std::string &utf8)
{
    if (utf8.empty()) {
        return {};
    }
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
    return out;
}

std::string wideToUtf8(const std::wstring &wide)
{
    if (wide.empty()) {
        return {};
    }
    int len = WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string toLowerAscii(std::string s)
{
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

std::wstring toLowerWide(std::wstring s)
{
    for (wchar_t &c : s) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c - L'A' + L'a');
        }
    }
    return s;
}

std::wstring getExecutableDir()
{
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0) {
        return L".";
    }
    std::filesystem::path p(buf);
    return p.parent_path().wstring();
}

std::wstring getDataDir()
{
    std::filesystem::path dir = std::filesystem::path(getExecutableDir()) / L"Data";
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

std::wstring expandEnvVars(const std::wstring &path)
{
    if (path.find(L'%') == std::wstring::npos) {
        return path;
    }
    DWORD needed = ExpandEnvironmentStringsW(path.c_str(), nullptr, 0);
    if (needed == 0) {
        return path;
    }
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(path.c_str(), out.data(), needed);
    if (written == 0) {
        return path;
    }
    while (!out.empty() && out.back() == L'\0') {
        out.pop_back();
    }
    return out;
}

std::wstring normalizePath(const std::wstring &path)
{
    std::wstring p = expandEnvVars(path);
    while (!p.empty() && (p.front() == L' ' || p.front() == L'"')) {
        p.erase(p.begin());
    }
    while (!p.empty() && (p.back() == L' ' || p.back() == L'"')) {
        p.pop_back();
    }
    std::replace(p.begin(), p.end(), L'/', L'\\');
    return p;
}

std::wstring extractExecutableFromCommandLine(const std::wstring &cmdLine)
{
    std::wstring s = expandEnvVars(cmdLine);
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t')) {
        ++start;
    }
    if (start >= s.size()) {
        return {};
    }
    if (s[start] == L'"') {
        size_t endQuote = s.find(L'"', start + 1);
        if (endQuote != std::wstring::npos) {
            return normalizePath(s.substr(start + 1, endQuote - start - 1));
        }
        return normalizePath(s.substr(start + 1));
    }

    // Look for common executable extensions first (handles unquoted paths with spaces)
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
    if (space == std::wstring::npos) {
        return normalizePath(s.substr(start));
    }
    return normalizePath(s.substr(start, space - start));
}

std::vector<std::wstring> getDefaultMonitorDirs()
{
    std::vector<std::wstring> dirs;
    auto addKnown = [&](REFKNOWNFOLDERID id) {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p)) && p) {
            std::wstring path(p);
            CoTaskMemFree(p);
            std::error_code ec;
            if (std::filesystem::exists(path, ec)) {
                dirs.push_back(path);
            }
        }
    };
    addKnown(FOLDERID_Downloads);
    addKnown(FOLDERID_Desktop);

    wchar_t tmpBuf[MAX_PATH] = {};
    DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
    if (tmpLen > 0) {
        std::wstring tmp(tmpBuf, tmpLen);
        while (!tmp.empty() && tmp.back() == L'\\') {
            tmp.pop_back();
        }
        std::error_code ec;
        if (std::filesystem::exists(tmp, ec)) {
            dirs.push_back(tmp);
        }
    }
    return dirs;
}

bool readFileUtf8(const std::wstring &filePath, std::string &out)
{
    std::ifstream ifs(std::filesystem::path(filePath), std::ios::binary);
    if (!ifs) {
        return false;
    }
    out.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    // Strip UTF-8 BOM if present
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
        if (!ofs) {
            return false;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) {
            return false;
        }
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
