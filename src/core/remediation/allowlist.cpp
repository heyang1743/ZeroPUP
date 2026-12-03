#include "core/remediation/allowlist.h"
#include "common/minijson.h"
#include "common/paths.h"

#include <windows.h>

#include <atomic>

namespace zeropup {

namespace {
std::atomic<uint64_t> g_allowSeq { 1 };
}

bool Allowlist::load(const std::wstring &jsonPath)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_jsonPath = jsonPath;
    m_entries.clear();

    std::string raw;
    if (!readFileUtf8(jsonPath, raw)) {
        return true; // Fresh allowlist is valid
    }

    minijson::Value root;
    if (!minijson::parse(raw, root)) {
        return false;
    }
    for (const auto &v : root.get("entries").asArray()) {
        AllowlistEntry e;
        e.id = v.get("id").asString();
        e.type = v.get("type").asString();
        e.value = v.get("value").asString();
        e.note = v.get("note").asString();
        e.createdAt = v.get("created_at").asString();
        if (!e.id.empty() && !e.type.empty() && !e.value.empty()) {
            m_entries.push_back(std::move(e));
        }
    }
    return true;
}

bool Allowlist::save() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return saveLocked();
}

bool Allowlist::saveLocked() const
{
    if (m_jsonPath.empty()) return false;
    minijson::Value root = minijson::Value::object();
    minijson::Value arr = minijson::Value::array();
    for (const auto &e : m_entries) {
        minijson::Value v = minijson::Value::object();
        v.set("id", e.id);
        v.set("type", e.type);
        v.set("value", e.value);
        v.set("note", e.note);
        v.set("created_at", e.createdAt);
        arr.push(std::move(v));
    }
    root.set("entries", std::move(arr));
    return writeFileUtf8Atomic(m_jsonPath, root.dump());
}

std::vector<AllowlistEntry> Allowlist::list() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_entries;
}

AllowlistEntry Allowlist::add(const std::string &type, const std::string &value, const std::string &note)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::string normVal = value;
    if (type == "sha256" || type == "path") {
        normVal = toLowerAscii(normVal);
    }

    for (const auto &existing : m_entries) {
        if (existing.type == type && toLowerAscii(existing.value) == toLowerAscii(normVal)) {
            return existing;
        }
    }

    AllowlistEntry e;
    e.id = "allow-" + std::to_string(GetTickCount64()) + "-" + std::to_string(g_allowSeq.fetch_add(1));
    e.type = type;
    e.value = value;
    e.note = note;
    e.createdAt = currentTimestamp();
    m_entries.push_back(e);
    saveLocked();
    return e;
}

bool Allowlist::remove(const std::string &id)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it) {
        if (it->id == id) {
            m_entries.erase(it);
            saveLocked();
            return true;
        }
    }
    return false;
}

bool Allowlist::isSha256Allowed(const std::string &sha256) const
{
    if (sha256.empty()) return false;
    const std::string low = toLowerAscii(sha256);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &e : m_entries) {
        if (e.type == "sha256" && toLowerAscii(e.value) == low) {
            return true;
        }
    }
    return false;
}

bool Allowlist::isPathAllowed(const std::wstring &path) const
{
    if (path.empty()) return false;
    const std::string low = toLowerAscii(wideToUtf8(normalizePath(path)));
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &e : m_entries) {
        if (e.type == "path" && toLowerAscii(e.value) == low) {
            return true;
        }
    }
    return false;
}

bool Allowlist::isSignerAllowed(const std::string &signer) const
{
    if (signer.empty()) return false;
    const std::string low = toLowerAscii(signer);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &e : m_entries) {
        if (e.type == "signer" && low.find(toLowerAscii(e.value)) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace zeropup
