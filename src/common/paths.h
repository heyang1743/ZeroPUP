#pragma once

#include <string>
#include <vector>

namespace zeropup {

struct UserProfileFolders {
    std::wstring downloads;
    std::wstring desktop;
    std::wstring localTemp;
    std::wstring startup;
    std::wstring startMenuPrograms;
    std::wstring taskbarPinned;
};

std::wstring utf8ToWide(const std::string &utf8);
std::string wideToUtf8(const std::wstring &wide);
std::string toLowerAscii(std::string s);
std::wstring toLowerWide(std::wstring s);

std::wstring getExecutableDir();

// Returns C:\ProgramData\ZeroPUP (or ZEROPUP_DATA_DIR env var when set for isolated testing).
std::wstring getDataDir();

// Returns <installDir>\rules (or CWD\rules fallback during development).
std::wstring getRulesDir();

// Returns true if ZeroPUP is running from a system Program Files installation directory.
bool isRunningFromProgramFiles();

std::wstring expandEnvVars(const std::wstring &path);
std::wstring normalizePath(const std::wstring &path);
std::wstring extractExecutableFromCommandLine(const std::wstring &cmdLine);

// Translates NT kernel/device paths (\SystemRoot\, \??\C:\, \Device\HarddiskVolumeX\) to Win32 paths.
std::wstring normalizeNtDevicePath(const std::wstring &ntPath);

// Resolves HKLM\...\Services\<Name>\ImagePath (all 6 Windows kernel driver path formats) to Win32 path.
std::wstring resolveKernelDriverPath(
        const std::wstring &rawImagePath, const std::wstring &serviceName, uint32_t serviceType);

// Returns true if normalized Win32 path resides inside %SystemRoot%\System32 or %SystemRoot%\SysWOW64.
bool isUnderWindowsSystemDir(const std::wstring &win32Path);

// Session-0 safe enumeration of active interactive users' profile folders via WTSQueryUserToken
// (falls back to current process token when running outside LocalSystem, e.g., CLI/tests).
std::vector<UserProfileFolders> enumerateActiveUserFolders();

// Common user directories monitored by default (all active users' Downloads, Desktop, Temp).
std::vector<std::wstring> getDefaultMonitorDirs();

// Read/write UTF-8 text files safely.
bool readFileUtf8(const std::wstring &filePath, std::string &out);
bool writeFileUtf8Atomic(const std::wstring &filePath, const std::string &content);

// Current ISO-8601 local timestamp (YYYY-MM-DD HH:MM:SS).
std::string currentTimestamp();

} // namespace zeropup
