#pragma once

#include <mutex>
#include <string>

namespace zeropup {

enum class LogLevel { Debug = 0, Info = 1, Warn = 2, Error = 3 };

class Logger
{
public:
    static Logger &instance();

    void init(const std::wstring &logFilePath, LogLevel minLevel = LogLevel::Info);
    void log(LogLevel level, const std::string &component, const std::string &message);

private:
    Logger() = default;

    std::mutex m_mutex;
    std::wstring m_filePath;
    LogLevel m_minLevel = LogLevel::Info;
    bool m_initialized = false;
};

inline void logInfo(const std::string &comp, const std::string &msg)
{
    Logger::instance().log(LogLevel::Info, comp, msg);
}
inline void logWarn(const std::string &comp, const std::string &msg)
{
    Logger::instance().log(LogLevel::Warn, comp, msg);
}
inline void logError(const std::string &comp, const std::string &msg)
{
    Logger::instance().log(LogLevel::Error, comp, msg);
}

} // namespace zeropup
