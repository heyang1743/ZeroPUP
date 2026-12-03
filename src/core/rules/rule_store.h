#pragma once

#include "core/types.h"

#include <mutex>
#include <string>
#include <vector>

namespace zeropup {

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

struct RuleSnapshot {
    std::string updatedAt;
    std::vector<std::string> trustedSignersLower;
    std::vector<PupSignerRule> pupSigners;
    std::vector<PupMetadataRule> pupMetadata;
    std::vector<PersistencePatternRule> persistencePatterns;
    std::vector<std::string> protectedBrowsersLower;
    std::vector<std::string> suspiciousArgPatternsLower;
};

class RuleStore
{
public:
    bool loadFromDirectory(const std::wstring &rulesDir, std::string &outError);
    RuleSnapshot snapshot() const;

    bool isTrustedSigner(const std::string &signerName) const;

private:
    mutable std::mutex m_mutex;
    RuleSnapshot m_data;
};

} // namespace zeropup
