#include "core/security/integrity_guard.h"
#include "common/logger.h"
#include "common/paths.h"
#include "common/sha256.h"

#include <windows.h>

#include <atomic>
#include <filesystem>

namespace zeropup {

namespace {
std::atomic<uint64_t> g_tamperSeq { 1 };
}

void IntegrityGuard::clear()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_files.clear();
}

bool IntegrityGuard::sealFile(const std::string &label, const std::wstring &filePath)
{
    std::string content;
    if (!readFileUtf8(filePath, content)) {
        return false;
    }
    SealedFile sf;
    sf.label = label;
    sf.path = filePath;
    sf.expectedSha256 = sha256String(content);
    sf.cleanContent = std::move(content);

    std::lock_guard<std::mutex> lock(m_mutex);
    m_files[label] = std::move(sf);
    return true;
}

bool IntegrityGuard::refreshSeal(const std::string &label)
{
    std::wstring path;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_files.find(label);
        if (it == m_files.end()) {
            return false;
        }
        path = it->second.path;
    }
    return sealFile(label, path);
}

std::vector<TamperEvent> IntegrityGuard::verifyAndHeal()
{
    std::vector<TamperEvent> events;
    std::lock_guard<std::mutex> lock(m_mutex);

    for (auto &[label, sf] : m_files) {
        std::string current;
        const bool exists = readFileUtf8(sf.path, current);
        const std::string currentHash = exists ? sha256String(current) : std::string {};

        if (!exists || currentHash != sf.expectedSha256) {
            const bool restored = writeFileUtf8Atomic(sf.path, sf.cleanContent);
            ++m_totalHeals;

            TamperEvent ev;
            ev.id = "tmp-" + std::to_string(GetTickCount64()) + "-" + std::to_string(g_tamperSeq.fetch_add(1));
            ev.timestamp = currentTimestamp();
            ev.kind = "file_tamper_healed";
            ev.target = wideToUtf8(sf.path);
            ev.details = std::string(exists ? "Unauthorized modification detected on " : "Unauthorized deletion detected on ")
                    + label + (restored ? " — automatically restored from sealed baseline."
                                        : " — auto-restore failed (check file permissions).");

            logWarn("IntegrityGuard", ev.details);
            events.push_back(std::move(ev));
        }
    }

    return events;
}

size_t IntegrityGuard::sealedCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_files.size();
}

size_t IntegrityGuard::totalHeals() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_totalHeals;
}

} // namespace zeropup
