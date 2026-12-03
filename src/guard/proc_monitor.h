#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <unordered_set>

namespace zeropup {

// Lightweight user-mode process watcher that detects newly spawned processes,
// resolves full image paths, and invokes a callback for PUP rule evaluation.
class ProcMonitor
{
public:
    using NewProcessCallback = std::function<void(uint32_t pid, const std::wstring &imagePath)>;

    ProcMonitor() = default;
    ~ProcMonitor();

    void start(NewProcessCallback callback);
    void stop();
    bool isRunning() const { return m_running.load(); }

    static bool suspendProcess(uint32_t pid, bool suspend);

private:
    void loop();

    NewProcessCallback m_callback;
    std::atomic<bool> m_running { false };
    std::thread m_thread;
};

} // namespace zeropup
