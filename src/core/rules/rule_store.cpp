#include "core/rules/rule_store.h"
#include "common/logger.h"
#include "common/minijson.h"
#include "common/paths.h"

#include <filesystem>

namespace zeropup {

namespace {

std::vector<std::string> parseLowerStringArray(const minijson::Value &val)
{
    std::vector<std::string> out;
    if (!val.isArray()) return out;
    for (const auto &item : val.asArray()) {
        std::string s = toLowerAscii(item.asString());
        if (!s.empty()) {
            out.push_back(std::move(s));
        }
    }
    return out;
}

} // namespace

bool RuleStore::loadFromDirectory(const std::wstring &rulesDir, std::string &outError)
{
    RuleSnapshot next;
    std::filesystem::path dir(rulesDir);

    // 1. Load trusted_signers.json
    {
        std::string raw;
        std::wstring path = (dir / L"trusted_signers.json").wstring();
        if (readFileUtf8(path, raw)) {
            minijson::Value root;
            if (!minijson::parse(raw, root)) {
                outError = "Failed to parse trusted_signers.json";
                return false;
            }
            next.trustedSignersLower = parseLowerStringArray(root.get("trusted_signers"));
        } else {
            logWarn("RuleStore", "trusted_signers.json not found, using built-in Microsoft fallback");
            next.trustedSignersLower = { "microsoft windows", "microsoft corporation" };
        }
    }

    // 2. Load pup_rules.json
    {
        std::string raw;
        std::wstring path = (dir / L"pup_rules.json").wstring();
        if (!readFileUtf8(path, raw)) {
            outError = "pup_rules.json not found in rules directory";
            return false;
        }
        minijson::Value root;
        if (!minijson::parse(raw, root)) {
            outError = "Failed to parse pup_rules.json";
            return false;
        }
        next.updatedAt = root.get("updated_at").asString("unknown");

        for (const auto &v : root.get("pup_signers").asArray()) {
            PupSignerRule r;
            r.id = v.get("id").asString();
            r.name = v.get("name").asString();
            r.matchContainsLower = toLowerAscii(v.get("match_contains").asString());
            r.severity = severityFromString(v.get("severity").asString("high"));
            r.category = v.get("category").asString("adware");
            r.reason = v.get("reason").asString();
            if (!r.id.empty() && !r.matchContainsLower.empty()) {
                next.pupSigners.push_back(std::move(r));
            }
        }

        for (const auto &v : root.get("pup_metadata").asArray()) {
            PupMetadataRule r;
            r.id = v.get("id").asString();
            r.name = v.get("name").asString();
            r.filenameContainsLower = parseLowerStringArray(v.get("filename_contains"));
            r.companyContainsLower = parseLowerStringArray(v.get("company_contains"));
            r.productContainsLower = parseLowerStringArray(v.get("product_contains"));
            r.pathContainsLower = parseLowerStringArray(v.get("path_contains"));
            r.severity = severityFromString(v.get("severity").asString("high"));
            r.category = v.get("category").asString("pup");
            r.reason = v.get("reason").asString();
            if (!r.id.empty()) {
                next.pupMetadata.push_back(std::move(r));
            }
        }

        for (const auto &v : root.get("persistence_patterns").asArray()) {
            PersistencePatternRule r;
            r.id = v.get("id").asString();
            r.name = v.get("name").asString();
            r.nameContainsLower = parseLowerStringArray(v.get("name_contains"));
            r.commandContainsLower = parseLowerStringArray(v.get("command_contains"));
            r.severity = severityFromString(v.get("severity").asString("high"));
            r.category = v.get("category").asString("persistence");
            r.reason = v.get("reason").asString();
            if (!r.id.empty()) {
                next.persistencePatterns.push_back(std::move(r));
            }
        }

        const auto &sh = root.get("shortcut_hijack");
        if (sh.isObject()) {
            next.protectedBrowsersLower = parseLowerStringArray(sh.get("protected_browsers"));
            next.suspiciousArgPatternsLower = parseLowerStringArray(sh.get("suspicious_arg_patterns"));
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_data = std::move(next);
    }

    logInfo("RuleStore", "Loaded rules successfully");
    return true;
}

RuleSnapshot RuleStore::snapshot() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_data;
}

bool RuleStore::isTrustedSigner(const std::string &signerName) const
{
    if (signerName.empty()) return false;
    std::string lower = toLowerAscii(signerName);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &trusted : m_data.trustedSignersLower) {
        if (lower.find(trusted) != std::string::npos) {
            return true;
        }
    }
    return false;
}

} // namespace zeropup
