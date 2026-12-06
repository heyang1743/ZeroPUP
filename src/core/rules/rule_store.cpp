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

        for (const auto &v : root.get("pup_sha256").asArray()) {
            PupHashRule r;
            r.id = v.get("id").asString();
            r.name = v.get("name").asString();
            r.sha256Lower = toLowerAscii(v.get("sha256").asString());
            r.severity = severityFromString(v.get("severity").asString("high"));
            r.category = v.get("category").asString("pup");
            r.reason = v.get("reason").asString();
            if (!r.id.empty() && !r.sha256Lower.empty()) {
                next.pupHashes.push_back(std::move(r));
            }
        }

        for (const auto &v : root.get("context_override_rules").asArray()) {
            ContextOverrideRule r;
            r.id = v.get("id").asString();
            r.name = v.get("name").asString();
            r.pathContainsLower = parseLowerStringArray(v.get("path_contains"));
            r.filenameContainsLower = parseLowerStringArray(v.get("filename_contains"));
            r.commandContainsLower = parseLowerStringArray(v.get("command_contains"));
            r.severity = severityFromString(v.get("severity").asString("high"));
            r.category = v.get("category").asString("downloader");
            r.reason = v.get("reason").asString();
            if (!r.id.empty() && !r.pathContainsLower.empty()) {
                next.contextOverrides.push_back(std::move(r));
            }
        }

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
        next.hijackProgIdsLower = parseLowerStringArray(root.get("hijack_progids"));
    }

    // 3. Load driver_baseline.json (optional with safe built-in defaults)
    {
        std::string raw;
        std::wstring path = (dir / L"driver_baseline.json").wstring();
        if (readFileUtf8(path, raw)) {
            minijson::Value root;
            if (!minijson::parse(raw, root)) {
                outError = "Failed to parse driver_baseline.json";
                return false;
            }
            next.microsoftSignersLower = parseLowerStringArray(root.get("microsoft_signers"));
            next.criticalOsServicesLower = parseLowerStringArray(root.get("critical_os_services"));
            next.protectedClassFiltersLower = parseLowerStringArray(root.get("protected_class_filters"));
            next.watchedClassGuidsLower = parseLowerStringArray(root.get("watched_class_guids"));
            next.suspiciousDriverPathFragmentsLower =
                    parseLowerStringArray(root.get("suspicious_driver_path_fragments"));
        } else {
            logWarn("RuleStore", "driver_baseline.json not found, using built-in OS golden defaults");
            next.microsoftSignersLower = { "microsoft windows", "microsoft corporation",
                "microsoft windows publisher", "microsoft windows component publisher" };
            next.criticalOsServicesLower = { "tcpip", "netbt", "afd", "partmgr", "volsnap", "fvevol",
                "disk", "ntfs", "fltmgr", "kbdclass", "mouclass", "schedule", "winmgmt", "bits",
                "eventlog", "dnscache", "cryptsvc", "wuauserv", "lanmanserver", "termservice" };
            next.protectedClassFiltersLower = { "partmgr", "volsnap", "fvevol", "iorate", "rdyboost",
                "hwpolicy", "kbdclass", "mouclass", "disk", "fltmgr" };
            next.watchedClassGuidsLower = {
                "{4d36e967-e325-11ce-bfc1-08002be10318}",
                "{71a27cdd-812a-11d0-bec7-08002be2092f}",
                "{4d36e96b-e325-11ce-bfc1-08002be10318}",
                "{4d36e96f-e325-11ce-bfc1-08002be10318}",
                "{4d36e972-e325-11ce-bfc1-08002be10318}",
                "{36fc9e60-c465-11cf-8056-444553540000}"
            };
            next.suspiciousDriverPathFragmentsLower = {
                "\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\", "\\users\\public\\"
            };
        }
    }

    // 4. Load vulnerable_drivers.json (BYOVD & PUP kernel drivers)
    {
        std::string raw;
        std::wstring path = (dir / L"vulnerable_drivers.json").wstring();
        if (readFileUtf8(path, raw)) {
            minijson::Value root;
            if (!minijson::parse(raw, root)) {
                outError = "Failed to parse vulnerable_drivers.json";
                return false;
            }
            for (const auto &v : root.get("byovd_sha256").asArray()) {
                ByovdDriverRule r;
                r.id = v.get("id").asString();
                r.name = v.get("name").asString();
                r.sha256Lower = toLowerAscii(v.get("sha256").asString());
                r.cve = v.get("cve").asString();
                r.severity = severityFromString(v.get("severity").asString("high"));
                r.reason = v.get("reason").asString();
                if (!r.id.empty() && !r.sha256Lower.empty()) {
                    next.byovdDrivers.push_back(std::move(r));
                }
            }
            for (const auto &v : root.get("pup_driver_signers").asArray()) {
                PupSignerRule r;
                r.id = v.get("id").asString();
                r.name = v.get("name").asString();
                r.matchContainsLower = toLowerAscii(v.get("match_contains").asString());
                r.severity = severityFromString(v.get("severity").asString("high"));
                r.category = v.get("category").asString("driver");
                r.reason = v.get("reason").asString();
                if (!r.id.empty() && !r.matchContainsLower.empty()) {
                    next.pupDriverSigners.push_back(std::move(r));
                }
            }
            next.suspiciousDriverNamesLower = parseLowerStringArray(root.get("suspicious_driver_names"));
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

bool RuleStore::isMicrosoftSigner(const std::string &signerName) const
{
    if (signerName.empty()) return false;
    std::string lower = toLowerAscii(signerName);
    // Explicitly exclude Microsoft's third-party driver WHQL/Attestation publisher:
    // it signs third-party drivers (including PUP drivers like 2345 ttmtor.sys) and must
    // NEVER be treated as a native Windows OS component signer.
    if (lower.find("hardware compatibility publisher") != std::string::npos
            || lower.find("third party") != std::string::npos) {
        return false;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &ms : m_data.microsoftSignersLower) {
        if (lower.find(ms) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool RuleStore::isCriticalOsService(const std::string &serviceName) const
{
    if (serviceName.empty()) return false;
    std::string lower = toLowerAscii(serviceName);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &svc : m_data.criticalOsServicesLower) {
        if (lower == svc) return true;
    }
    return false;
}

bool RuleStore::isProtectedClassFilter(const std::string &filterName) const
{
    if (filterName.empty()) return false;
    std::string lower = toLowerAscii(filterName);
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &flt : m_data.protectedClassFiltersLower) {
        if (lower == flt) return true;
    }
    return false;
}

} // namespace zeropup
