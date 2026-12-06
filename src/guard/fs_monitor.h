#pragma once

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace zeropup {

// Watches user drop/download directories using Overlapped ReadDirectoryChangesW
// with per-path debouncing to inspect newly written executables/installers/shortcuts.
class FsMonitor
{
public:
    using FileCallback = std::function<void(const std::wstring &filePath)>;

    FsMonitor() = default;
    ~FsMonitor();

    void start(const std::vector<std::wstring> &dirs, FileCallback callback);
    void stop();
    bool isRunning() const { return m_running.load(); }
    std::vector<std::wstring> watchedDirs() const;

private:
    void watchDirectoryThread(std::wstring dirPath, bool recursive, bool driversOnly);
    bool shouldInspectNow(const std::wstring &fullPath);

    mutable std::mutex m_mutex;
    std::vector<std::wstring> m_dirs;
    FileCallback m_callback;
    std::atomic<bool> m_running { false };
    void *m_stopEvent = nullptr; // HANDLE
    std::vector<std::thread> m_threads;
    std::unordered_map<std::wstring, uint64_t> m_recentDebounce;
};

} // namespace zeropup
