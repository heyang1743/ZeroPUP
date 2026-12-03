#pragma once

#include "core/engines/engine_registry.h"
#include "core/types.h"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace zeropup {

struct ScanProgress {
    bool running = false;
    bool cancelled = false;
    std::string mode;               // "quick_pup" | "custom_path"
    size_t totalItems = 0;
    size_t scannedItems = 0;
    size_t detectionsCount = 0;
    std::string currentItem;
    std::string startedAt;
    std::string finishedAt;
};

class ScanManager
{
public:
    using ProgressCallback = std::function<void(const ScanProgress &)>;

    explicit ScanManager(EngineRegistry &engines);
    ~ScanManager();

    bool startQuickPupScan(ProgressCallback onProgress = nullptr);
    bool startCustomPathScan(const std::vector<std::wstring> &paths, ProgressCallback onProgress = nullptr);
    void cancel();

    ScanProgress progress() const;
    std::vector<DetectionHit> results() const;
    std::optional<DetectionHit> findHitById(const std::string &hitId) const;
    void removeHitById(const std::string &hitId);

private:
    bool launchScan(std::string mode, std::function<std::vector<ScanTarget>()> targetBuilder,
            ProgressCallback onProgress);

    EngineRegistry &m_engines;
    mutable std::mutex m_mutex;
    ScanProgress m_progress;
    std::vector<DetectionHit> m_results;
    std::atomic<bool> m_cancelFlag { false };
    std::atomic<bool> m_running { false };
    std::thread m_worker;
};

} // namespace zeropup
