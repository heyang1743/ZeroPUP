#pragma once

#include <string>
#include <vector>

namespace zeropup {

std::wstring utf8ToWide(const std::string &utf8);
std::string wideToUtf8(const std::wstring &wide);
std::string toLowerAscii(std::string s);
std::wstring toLowerWide(std::wstring s);

std::wstring getExecutableDir();
std::wstring getDataDir();
std::wstring getRulesDir();
std::wstring expandEnvVars(const std::wstring &path);
std::wstring normalizePath(const std::wstring &path);
std::wstring extractExecutableFromCommandLine(const std::wstring &cmdLine);

// Common user directories monitored by default (Downloads, Desktop, Temp).
std::vector<std::wstring> getDefaultMonitorDirs();

// Read entire UTF-8 text file safely.
bool readFileUtf8(const std::wstring &filePath, std::string &out);
bool writeFileUtf8Atomic(const std::wstring &filePath, const std::string &content);

// Current ISO-8601 local timestamp (YYYY-MM-DD HH:MM:SS).
std::string currentTimestamp();

} // namespace zeropup
