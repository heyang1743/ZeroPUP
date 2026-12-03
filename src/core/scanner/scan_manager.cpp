#include "core/scanner/scan_manager.h"
#include "common/logger.h"
#include "common/paths.h"
#include "core/scanner/system_enumerator.h"

namespace zeropup {

ScanManager::ScanManager(EngineRegistry &engines)
    : m_engines(engines)
{
}

ScanManager::~ScanManager()
{
    cancel();
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

bool ScanManager::startQuickPupScan(ProgressCallback onProgress)
{
    return launchScan("quick_pup", []() { return enumerateQuickPupTargets(); }, std::move(onProgress));
}

bool ScanManager::startCustomPathScan(
        const std::vector<std::wstring> &paths, ProgressCallback onProgress)
{
    return launchScan(
            "custom_path",
            [paths]() {
                std::vector<ScanTarget> all;
                for (const auto &p : paths) {
                    auto part = enumerateDirectoryTargets(p);
                    all.insert(all.end(), std::make_move_iterator(part.begin()),
                            std::make_move_iterator(part.end()));
                }
                return all;
            },
            std::move(onProgress));
}

bool ScanManager::launchScan(std::string mode,
        std::function<std::vector<ScanTarget>()> targetBuilder, ProgressCallback onProgress)
{
    if (m_running.exchange(true)) {
        return false; // Already scanning
    }
    if (m_worker.joinable()) {
        m_worker.join();
    }

    m_cancelFlag.store(false);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_results.clear();
        m_progress = {};
        m_progress.running = true;
        m_progress.mode = mode;
        m_progress.startedAt = currentTimestamp();
        m_progress.currentItem = "Enumerating targets...";
    }

    m_worker = std::thread([this, mode = std::move(mode), builder = std::move(targetBuilder),
                                   cb = std::move(onProgress)]() {
        logInfo("ScanManager", "Starting scan mode=" + mode);
        if (cb) cb(progress());

        auto targets = builder();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_progress.totalItems = targets.size();
        }
        if (cb) cb(progress());

        size_t idx = 0;
        for (const auto &target : targets) {
            if (m_cancelFlag.load()) {
                break;
            }
            ++idx;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_progress.scannedItems = idx;
                m_progress.currentItem = !target.displayName.empty()
                        ? target.displayName
                        : wideToUtf8(target.filePath);
            }

            if (auto hit = m_engines.inspectTarget(target)) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_results.push_back(std::move(*hit));
                m_progress.detectionsCount = m_results.size();
            }

            if (cb && (idx % 12 == 0 || idx == targets.size())) {
                cb(progress());
            }
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_progress.running = false;
            m_progress.cancelled = m_cancelFlag.load();
            m_progress.finishedAt = currentTimestamp();
            m_progress.currentItem.clear();
        }
        m_running.store(false);
        logInfo("ScanManager", "Scan finished: scanned=" + std::to_string(idx)
                        + " hits=" + std::to_string(progress().detectionsCount));
        if (cb) cb(progress());
    });

    return true;
}

void ScanManager::cancel()
{
    m_cancelFlag.store(true);
}

ScanProgress ScanManager::progress() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_progress;
}

std::vector<DetectionHit> ScanManager::results() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_results;
}

std::optional<DetectionHit> ScanManager::findHitById(const std::string &hitId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &h : m_results) {
        if (h.id == hitId) {
            return h;
        }
    }
    return std::nullopt;
}

void ScanManager::removeHitById(const std::string &hitId)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_results.begin(); it != m_results.end(); ++it) {
        if (it->id == hitId) {
            m_results.erase(it);
            m_progress.detectionsCount = m_results.size();
            return;
        }
    }
}

} // namespace zeropup
