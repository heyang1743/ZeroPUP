#pragma once

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace zeropup {

struct TamperEvent {
    std::string id;
    std::string timestamp;
    std::string kind;      // "file_tamper_healed" | "suspend_detected" | "unexpected_termination_recovered" | "dacl_hardened"
    std::string target;
    std::string details;
};

// Protects critical ZeroPUP rule and configuration files from unauthorized external
// tampering or deletion by sealing SHA-256 + clean in-memory snapshots and auto-healing
// whenever on-disk drift is detected.
class IntegrityGuard
{
public:
    void clear();

    // Record the current on-disk contents as the trusted baseline for a watched file.
    bool sealFile(const std::string &label, const std::wstring &filePath);

    // Refresh baseline after an authorized internal change (e.g., user saved config/allowlist).
    bool refreshSeal(const std::string &label);

    // Verify all sealed files; automatically restore any tampered/deleted file and return events.
    std::vector<TamperEvent> verifyAndHeal();

    size_t sealedCount() const;
    size_t totalHeals() const;

private:
    struct SealedFile {
        std::string label;
        std::wstring path;
        std::string expectedSha256;
        std::string cleanContent;
    };

    mutable std::mutex m_mutex;
    std::unordered_map<std::string, SealedFile> m_files;
    size_t m_totalHeals = 0;
};

} // namespace zeropup
