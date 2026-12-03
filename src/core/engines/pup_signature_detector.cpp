#include "core/engines/pup_signature_detector.h"
#include "common/paths.h"

namespace zeropup {

std::optional<DetectionHit> PupSignatureDetector::evaluate(const InspectContext &ctx) const
{
    if (ctx.signature.signerName.empty()) {
        return std::nullopt;
    }

    const std::string signerLower = toLowerAscii(ctx.signature.signerName);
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
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "Signer \"" + ctx.signature.signerName + "\" matched rule " + rule.id
                    + " (" + rule.reason + ")";
            return hit;
        }
    }
    return std::nullopt;
}

} // namespace zeropup
