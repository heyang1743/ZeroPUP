#include "core/engines/pup_signature_detector.h"
#include "common/paths.h"

#include <filesystem>

namespace zeropup {

std::optional<DetectionHit> PupSignatureDetector::evaluate(const InspectContext &ctx) const
{
    // 1. Exact user-mode PUP SHA-256 match (highest priority — overrides trusted/renamed/stripped files)
    if (!ctx.sha256.empty() && !ctx.rules.pupHashes.empty()) {
        const std::string hashLower = toLowerAscii(ctx.sha256);
        for (const auto &rule : ctx.rules.pupHashes) {
            if (hashLower == rule.sha256Lower) {
                DetectionHit hit;
                hit.targetKind = ctx.target.kind;
                hit.ruleId = rule.id;
                hit.ruleName = rule.name;
                hit.engineName = name();
                hit.category = rule.category;
                hit.severity = rule.severity;
                hit.displayName = !ctx.target.displayName.empty()
                        ? ctx.target.displayName
                        : wideToUtf8(std::filesystem::path(ctx.target.filePath).filename().wstring());
                hit.filePath = ctx.target.filePath;
                hit.location = ctx.target.extraLocation;
                hit.valueName = ctx.target.extraValueName;
                hit.signerName = ctx.signature.signerName;
                hit.signatureValid = ctx.signature.isValid;
                hit.sha256 = ctx.sha256;
                hit.pid = ctx.target.pid;
                hit.evidence = "Exact SHA-256 matched rule " + rule.id + " (" + rule.reason + ")";
                return hit;
            }
        }
    }

    // 2. Match primary AND all nested Authenticode signers against known PUP signers
    std::vector<std::string> candidates = ctx.signature.allSignerNames;
    if (candidates.empty() && !ctx.signature.signerName.empty()) {
        candidates.push_back(ctx.signature.signerName);
    }
    if (candidates.empty()) {
        return std::nullopt;
    }

    for (const auto &signer : candidates) {
        const std::string signerLower = toLowerAscii(signer);
        for (const auto &rule : ctx.rules.pupSigners) {
            if (signerLower.find(rule.matchContainsLower) != std::string::npos) {
                DetectionHit hit;
                hit.targetKind = ctx.target.kind;
                hit.ruleId = rule.id;
                hit.ruleName = rule.name;
                hit.engineName = name();
                hit.category = rule.category;
                hit.severity = rule.severity;
                hit.displayName = ctx.target.displayName;
                hit.filePath = ctx.target.filePath;
                hit.location = ctx.target.extraLocation;
                hit.valueName = ctx.target.extraValueName;
                hit.signerName = signer;
                hit.signatureValid = ctx.signature.isValid;
                hit.sha256 = ctx.sha256;
                hit.pid = ctx.target.pid;
                const bool isNested = (!ctx.signature.signerName.empty()
                        && toLowerAscii(ctx.signature.signerName) != signerLower);
                hit.evidence = std::string(isNested ? "Nested signer \"" : "Signer \"")
                        + signer + "\" matched rule " + rule.id + " (" + rule.reason + ")";
                return hit;
            }
        }
    }
    return std::nullopt;
}

} // namespace zeropup
