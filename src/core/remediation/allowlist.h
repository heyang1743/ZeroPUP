#pragma once

#include "core/types.h"

#include <mutex>
#include <string>
#include <vector>

namespace zeropup {

class Allowlist
{
public:
    bool load(const std::wstring &jsonPath);
    bool save() const;

    std::vector<AllowlistEntry> list() const;
    AllowlistEntry add(const std::string &type, const std::string &value, const std::string &note);
    bool remove(const std::string &id);

    bool isSha256Allowed(const std::string &sha256) const;
    bool isPathAllowed(const std::wstring &path) const;
    bool isSignerAllowed(const std::string &signer) const;

private:
    bool saveLocked() const;

    mutable std::mutex m_mutex;
    std::wstring m_jsonPath;
    std::vector<AllowlistEntry> m_entries;
};

} // namespace zeropup
