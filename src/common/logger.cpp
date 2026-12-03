#include "common/logger.h"

#include <windows.h>

#include <cstdio>
#include <filesystem>
#include <fstream>

namespace zeropup {

Logger &Logger::instance()
{
    static Logger inst;
    return inst;
}

void Logger::init(const std::wstring &logFilePath, LogLevel minLevel)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_filePath = logFilePath;
    m_minLevel = minLevel;
    std::error_code ec;
    std::filesystem::path p(logFilePath);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    m_initialized = true;
}

void Logger::log(LogLevel level, const std::string &component, const std::string &message)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (static_cast<int>(level) < static_cast<int>(m_minLevel)) {
        return;
    }

    SYSTEMTIME st {};
    GetLocalTime(&st);
    const char *lvl = "INFO";
    switch (level) {
    case LogLevel::Debug: lvl = "DEBUG"; break;
    case LogLevel::Info:  lvl = "INFO";  break;
    case LogLevel::Warn:  lvl = "WARN";  break;
    case LogLevel::Error: lvl = "ERROR"; break;
    }

    char prefix[128];
    std::snprintf(prefix, sizeof(prefix), "%04u-%02u-%02u %02u:%02u:%02u.%03u [%s] [%s] ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            lvl, component.c_str());

    std::string line = std::string(prefix) + message + "\n";

    if (m_initialized && !m_filePath.empty()) {
        // Simple 4 MB rotation
        std::error_code ec;
        auto sz = std::filesystem::file_size(m_filePath, ec);
        if (!ec && sz > 4 * 1024 * 1024) {
            std::wstring backup = m_filePath + L".old";
            std::filesystem::rename(m_filePath, backup, ec);
        }
        std::ofstream ofs(std::filesystem::path(m_filePath), std::ios::app | std::ios::binary);
        if (ofs) {
            ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
        }
    }

    OutputDebugStringA(line.c_str());
}

} // namespace zeropup
