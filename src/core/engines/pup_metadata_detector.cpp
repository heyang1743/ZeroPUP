#include "core/engines/pup_metadata_detector.h"
#include "common/paths.h"

#include <filesystem>

namespace zeropup {

namespace {

std::string findAnyMatch(const std::string &haystackLower, const std::vector<std::string> &needles)
{
    if (haystackLower.empty()) return {};
    for (const auto &n : needles) {
        if (!n.empty() && haystackLower.find(n) != std::string::npos) {
            return n;
        }
    }
    return {};
}

} // namespace

std::optional<DetectionHit> PupMetadataDetector::evaluate(const InspectContext &ctx) const
{
    if (ctx.signatureTrusted) {
        return std::nullopt;
    }
    if (ctx.target.filePath.empty()) {
        return std::nullopt;
    }

    std::filesystem::path p(ctx.target.filePath);
    const std::string fullPathLower = toLowerAscii(wideToUtf8(ctx.target.filePath));
    const std::string fileNameLower = toLowerAscii(wideToUtf8(p.filename().wstring()));
    const std::string companyLower = toLowerAscii(ctx.metadata.companyName);
    const std::string productLower = toLowerAscii(ctx.metadata.productName);
    const std::string origNameLower = toLowerAscii(ctx.metadata.originalFilename);

    for (const auto &rule : ctx.rules.pupMetadata) {
        std::string matchedField;
        std::string matchedPattern;

        if (auto m = findAnyMatch(fileNameLower, rule.filenameContainsLower); !m.empty()) {
            matchedField = "filename";
            matchedPattern = m;
        } else if (auto m = findAnyMatch(origNameLower, rule.filenameContainsLower); !m.empty()) {
            matchedField = "original_filename";
            matchedPattern = m;
        } else if (auto m = findAnyMatch(companyLower, rule.companyContainsLower); !m.empty()) {
            matchedField = "company";
            matchedPattern = m;
        } else if (auto m = findAnyMatch(productLower, rule.productContainsLower); !m.empty()) {
            matchedField = "product";
            matchedPattern = m;
        } else if (auto m = findAnyMatch(fullPathLower, rule.pathContainsLower); !m.empty()) {
            matchedField = "path";
            matchedPattern = m;
        }

        if (!matchedField.empty()) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = rule.id;
            hit.ruleName = rule.name;
            hit.engineName = name();
            hit.category = rule.category;
            hit.severity = rule.severity;
            hit.displayName = ctx.target.displayName.empty()
                    ? wideToUtf8(p.filename().wstring())
                    : ctx.target.displayName;
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "Matched " + matchedField + " pattern \"" + matchedPattern + "\" (" + rule.reason + ")";
            return hit;
        }
    }
    return std::nullopt;
}

} // namespace zeropup
