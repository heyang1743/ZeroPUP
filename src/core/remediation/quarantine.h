#pragma once

#include "core/types.h"

#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace zeropup {

// Reversible quarantine vault storing obfuscated .zpq blobs plus JSON recovery metadata.
class QuarantineVault
{
public:
    bool init(const std::wstring &vaultDir);

    std::vector<QuarantineEntry> list() const;

    // Move & obfuscate a file into the quarantine vault.
    std::optional<QuarantineEntry> quarantineFile(
            const DetectionHit &hit, std::string &outError);

    // Record a repaired shortcut (without deleting the shortcut itself) so its args can be restored if needed.
    std::optional<QuarantineEntry> recordShortcutRepair(
            const DetectionHit &hit);

    // Restore a quarantined file or shortcut arguments back to original location.
    bool restore(const std::string &id, std::string &outError, QuarantineEntry *outRestored = nullptr);

    // Permanently delete a quarantined item from the vault.
    bool removePermanently(const std::string &id, std::string &outError);

private:
    bool loadIndexLocked();
    bool saveIndexLocked() const;

    mutable std::mutex m_mutex;
    std::wstring m_vaultDir;
    std::wstring m_indexPath;
    std::vector<QuarantineEntry> m_entries;
};

} // namespace zeropup
