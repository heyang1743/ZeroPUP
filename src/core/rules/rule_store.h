#pragma once

#include "core/types.h"

#include <mutex>
#include <string>
#include <vector>

namespace zeropup {

struct PupHashRule {
    std::string id;
    std::string name;
    std::string sha256Lower;
    Severity severity = Severity::High;
    std::string category;
    std::string reason;
};

struct ContextOverrideRule {
    std::string id;
    std::string name;
    std::vector<std::string> pathContainsLower;
    std::vector<std::string> filenameContainsLower;
    std::vector<std::string> commandContainsLower;
    Severity severity = Severity::High;
    std::string category;
    std::string reason;
};

struct PupSignerRule {
    std::string id;
    std::string name;
    std::string matchContainsLower;
    Severity severity = Severity::High;
    std::string category;
    std::string reason;
};

struct PupMetadataRule {
    std::string id;
    std::string name;
    std::vector<std::string> filenameContainsLower;
    std::vector<std::string> companyContainsLower;
    std::vector<std::string> productContainsLower;
    std::vector<std::string> pathContainsLower;
    Severity severity = Severity::High;
    std::string category;
    std::string reason;
};

struct PersistencePatternRule {
    std::string id;
    std::string name;
    std::vector<std::string> nameContainsLower;
    std::vector<std::string> commandContainsLower;
    Severity severity = Severity::High;
    std::string category;
    std::string reason;
};

struct ByovdDriverRule {
    std::string id;
    std::string name;
    std::string sha256Lower;
    std::string cve;
    Severity severity = Severity::High;
    std::string reason;
};

struct RuleSnapshot {
    std::string updatedAt;
    std::vector<std::string> trustedSignersLower;
    std::vector<PupHashRule> pupHashes;
    std::vector<ContextOverrideRule> contextOverrides;
    std::vector<PupSignerRule> pupSigners;
    std::vector<PupMetadataRule> pupMetadata;
    std::vector<PersistencePatternRule> persistencePatterns;
    std::vector<std::string> protectedBrowsersLower;
    std::vector<std::string> suspiciousArgPatternsLower;
    std::vector<std::string> hijackProgIdsLower;

    // v1.1.7 Desktop Wallpaper / Shell / .url Hijack rules
    std::vector<std::string> maliciousUrlShortcutPatternsLower;
    std::vector<std::string> suspiciousWallpaperPathFragmentsLower;
    std::vector<std::string> protectedDesktopNamespacesLower;

    // v1.1.2 Golden Baseline & BYOVD/Driver rules
    std::vector<std::string> microsoftSignersLower;
    std::vector<std::string> criticalOsServicesLower;
    std::vector<std::string> protectedClassFiltersLower;
    std::vector<std::string> watchedClassGuidsLower;
    std::vector<std::string> suspiciousDriverPathFragmentsLower;
    std::vector<ByovdDriverRule> byovdDrivers;
    std::vector<PupSignerRule> pupDriverSigners;
    std::vector<std::string> suspiciousDriverNamesLower;
};

class RuleStore
{
public:
    bool loadFromDirectory(const std::wstring &rulesDir, std::string &outError);
    RuleSnapshot snapshot() const;

    bool isTrustedSigner(const std::string &signerName) const;
    bool isMicrosoftSigner(const std::string &signerName) const;
    bool isCriticalOsService(const std::string &serviceName) const;
    bool isProtectedClassFilter(const std::string &filterName) const;

private:
    mutable std::mutex m_mutex;
    RuleSnapshot m_data;
};

} // namespace zeropup
