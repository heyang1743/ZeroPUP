#include "core/remediation/quarantine.h"
#include "common/minijson.h"
#include "common/paths.h"
#include "common/sha256.h"
#include "core/inspect/lnk_parser.h"

#include <windows.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <vector>

namespace zeropup {

namespace {

// Simple reversible vault container magic + XOR mask so quarantined executables cannot run accidentally.
constexpr char kMagic[8] = { 'Z', 'P', 'Q', 'V', 'A', 'U', 'L', 'T' };
constexpr uint8_t kXorMask = 0x5A;
std::atomic<uint64_t> g_qSeq { 1 };

bool encodeToVaultFile(const std::wstring &srcPath, const std::wstring &dstPath)
{
    std::ifstream ifs(std::filesystem::path(srcPath), std::ios::binary);
    if (!ifs) return false;
    std::ofstream ofs(std::filesystem::path(dstPath), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    ofs.write(kMagic, sizeof(kMagic));
    std::vector<uint8_t> buf(64 * 1024);
    while (ifs) {
        ifs.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
        std::streamsize n = ifs.gcount();
        if (n <= 0) break;
        for (std::streamsize i = 0; i < n; ++i) {
            buf[static_cast<size_t>(i)] ^= kXorMask;
        }
        ofs.write(reinterpret_cast<const char *>(buf.data()), n);
        if (!ofs.good()) return false;
    }
    ofs.flush();
    return ofs.good();
}

bool decodeFromVaultFile(const std::wstring &vaultPath, const std::wstring &dstPath)
{
    std::ifstream ifs(std::filesystem::path(vaultPath), std::ios::binary);
    if (!ifs) return false;
    char hdr[8] = {};
    ifs.read(hdr, sizeof(hdr));
    if (ifs.gcount() != sizeof(hdr) || std::memcmp(hdr, kMagic, sizeof(kMagic)) != 0) {
        return false;
    }

    std::filesystem::path dst(dstPath);
    std::error_code ec;
    if (dst.has_parent_path()) {
        std::filesystem::create_directories(dst.parent_path(), ec);
    }

    std::ofstream ofs(dst, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    std::vector<uint8_t> buf(64 * 1024);
    while (ifs) {
        ifs.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
        std::streamsize n = ifs.gcount();
        if (n <= 0) break;
        for (std::streamsize i = 0; i < n; ++i) {
            buf[static_cast<size_t>(i)] ^= kXorMask;
        }
        ofs.write(reinterpret_cast<const char *>(buf.data()), n);
        if (!ofs.good()) return false;
    }
    ofs.flush();
    return ofs.good();
}

} // namespace

bool QuarantineVault::init(const std::wstring &vaultDir)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_vaultDir = vaultDir;
    std::error_code ec;
    std::filesystem::create_directories(m_vaultDir, ec);
    m_indexPath = (std::filesystem::path(m_vaultDir) / L"index.json").wstring();
    return loadIndexLocked();
}

bool QuarantineVault::loadIndexLocked()
{
    m_entries.clear();
    std::string raw;
    if (!readFileUtf8(m_indexPath, raw)) {
        return true;
    }
    minijson::Value root;
    if (!minijson::parse(raw, root)) {
        return false;
    }
    for (const auto &v : root.get("items").asArray()) {
        QuarantineEntry e;
        e.id = v.get("id").asString();
        e.timestamp = v.get("timestamp").asString();
        e.displayName = v.get("display_name").asString();
        e.ruleId = v.get("rule_id").asString();
        e.reason = v.get("reason").asString();
        e.sha256 = v.get("sha256").asString();
        e.originalPathUtf8 = v.get("original_path").asString();
        e.quarantineFileUtf8 = v.get("quarantine_file").asString();
        e.targetKind = v.get("target_kind").asString();
        e.locationUtf8 = v.get("location").asString();
        e.originalArgsUtf8 = v.get("original_args").asString();
        if (!e.id.empty()) {
            m_entries.push_back(std::move(e));
        }
    }
    return true;
}

bool QuarantineVault::saveIndexLocked() const
{
    minijson::Value root = minijson::Value::object();
    minijson::Value arr = minijson::Value::array();
    for (const auto &e : m_entries) {
        minijson::Value v = minijson::Value::object();
        v.set("id", e.id);
        v.set("timestamp", e.timestamp);
        v.set("display_name", e.displayName);
        v.set("rule_id", e.ruleId);
        v.set("reason", e.reason);
        v.set("sha256", e.sha256);
        v.set("original_path", e.originalPathUtf8);
        v.set("quarantine_file", e.quarantineFileUtf8);
        v.set("target_kind", e.targetKind);
        v.set("location", e.locationUtf8);
        v.set("original_args", e.originalArgsUtf8);
        arr.push(std::move(v));
    }
    root.set("items", std::move(arr));
    return writeFileUtf8Atomic(m_indexPath, root.dump());
}

std::vector<QuarantineEntry> QuarantineVault::list() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_entries;
}

std::optional<QuarantineEntry> QuarantineVault::quarantineFile(
        const DetectionHit &hit, std::string &outError)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (hit.filePath.empty()) {
        outError = "No target file path to quarantine";
        return std::nullopt;
    }
    std::error_code ec;
    if (!std::filesystem::exists(hit.filePath, ec)) {
        outError = "Target file no longer exists";
        return std::nullopt;
    }

    const std::string id = "q-" + std::to_string(GetTickCount64()) + "-" + std::to_string(g_qSeq.fetch_add(1));
    const std::wstring vaultFile = (std::filesystem::path(m_vaultDir) / utf8ToWide(id + ".zpq")).wstring();

    std::string hash = hit.sha256.empty() ? sha256File(hit.filePath) : hit.sha256;
    if (!encodeToVaultFile(hit.filePath, vaultFile)) {
        outError = "Failed to copy file into quarantine vault (file may be locked)";
        return std::nullopt;
    }

    // Clear read-only/hidden/system flags before removing original
    SetFileAttributesW(hit.filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileW(hit.filePath.c_str())) {
        // Schedule delete on reboot as fallback? Better: fail cleanly if locked so user knows
        DeleteFileW(vaultFile.c_str());
        outError = "Failed to remove original file (access denied or still locked)";
        return std::nullopt;
    }

    QuarantineEntry e;
    e.id = id;
    e.timestamp = currentTimestamp();
    e.displayName = hit.displayName;
    e.ruleId = hit.ruleId;
    e.reason = hit.evidence;
    e.sha256 = hash;
    e.originalPathUtf8 = wideToUtf8(hit.filePath);
    e.quarantineFileUtf8 = wideToUtf8(vaultFile);
    e.targetKind = targetKindToString(hit.targetKind);
    e.locationUtf8 = wideToUtf8(hit.location);
    m_entries.push_back(e);
    saveIndexLocked();
    return e;
}

std::optional<QuarantineEntry> QuarantineVault::recordShortcutRepair(const DetectionHit &hit)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    QuarantineEntry e;
    e.id = "q-" + std::to_string(GetTickCount64()) + "-" + std::to_string(g_qSeq.fetch_add(1));
    e.timestamp = currentTimestamp();
    e.displayName = hit.displayName;
    e.ruleId = hit.ruleId;
    e.reason = hit.evidence;
    e.originalPathUtf8 = wideToUtf8(hit.filePath);
    e.targetKind = targetKindToString(TargetKind::ShortcutHijack);
    e.locationUtf8 = wideToUtf8(hit.location);
    e.originalArgsUtf8 = wideToUtf8(hit.originalArgs);
    m_entries.push_back(e);
    saveIndexLocked();
    return e;
}

bool QuarantineVault::restore(
        const std::string &id, std::string &outError, QuarantineEntry *outRestored)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it) {
        if (it->id != id) continue;

        if (it->targetKind == "shortcut_hijack") {
            if (!setShortcutArguments(utf8ToWide(it->originalPathUtf8), utf8ToWide(it->originalArgsUtf8))) {
                outError = "Failed to restore shortcut arguments";
                return false;
            }
        } else {
            const std::wstring vaultFile = utf8ToWide(it->quarantineFileUtf8);
            const std::wstring origPath = utf8ToWide(it->originalPathUtf8);
            if (!decodeFromVaultFile(vaultFile, origPath)) {
                outError = "Failed to decode quarantined file to original path";
                return false;
            }
            DeleteFileW(vaultFile.c_str());
        }

        if (outRestored) {
            *outRestored = *it;
        }
        m_entries.erase(it);
        saveIndexLocked();
        return true;
    }
    outError = "Quarantine entry not found";
    return false;
}

bool QuarantineVault::removePermanently(const std::string &id, std::string &outError)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it) {
        if (it->id != id) continue;
        if (!it->quarantineFileUtf8.empty()) {
            DeleteFileW(utf8ToWide(it->quarantineFileUtf8).c_str());
        }
        m_entries.erase(it);
        saveIndexLocked();
        return true;
    }
    outError = "Quarantine entry not found";
    return false;
}

} // namespace zeropup
