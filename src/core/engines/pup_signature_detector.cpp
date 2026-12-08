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

    // 1.5. Corrupt / Copied Authenticode digest (TRUST_E_BAD_DIGEST — e.g. trojanized repackaged NSIS installer)
    // Scoped strictly to drop/installer locations & persistence/drivers so user-patched apps installed in Program Files
    // (or their UserChoice/DesktopShell associations) never false-positive!
    if (ctx.signature.isSigned && ctx.signature.hasBadDigest && !ctx.signature.isValid
            && !isUnderWindowsSystemDir(ctx.target.filePath)
            && ctx.target.kind != TargetKind::UserChoiceHijack
            && ctx.target.kind != TargetKind::DesktopShellHijack) {
        const std::string pLow = toLowerAscii(wideToUtf8(ctx.target.filePath));
        const bool isPersistentOrDriver = (ctx.target.kind == TargetKind::KernelDriver
                || ctx.target.kind == TargetKind::MinifilterDriver
                || ctx.target.kind == TargetKind::WindowsService
                || ctx.target.kind == TargetKind::ScheduledTask
                || ctx.target.kind == TargetKind::RegistryRun);
        const bool inDropDir = (pLow.find("\\downloads\\") != std::string::npos
                || pLow.find("\\temp\\") != std::string::npos
                || pLow.find("\\tmp\\") != std::string::npos
                || pLow.find("\\desktop\\") != std::string::npos
                || pLow.find("\\users\\public\\") != std::string::npos
                || pLow.find("\\$pluginsdir\\") != std::string::npos);
        if (isPersistentOrDriver || inDropDir) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = "PUP.Sig.CorruptCopiedSignature";
            hit.ruleName = "Corrupt or Copied Digital Signature (TRUST_E_BAD_DIGEST)";
            hit.engineName = name();
            hit.category = "downloader";
            hit.severity = Severity::High;
            hit.displayName = !ctx.target.displayName.empty()
                    ? ctx.target.displayName
                    : wideToUtf8(std::filesystem::path(ctx.target.filePath).filename().wstring());
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = false;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "Embedded Authenticode signature digest mismatch (TRUST_E_BAD_DIGEST; claimed signer: \""
                    + (ctx.signature.signerName.empty() ? "Unknown" : ctx.signature.signerName)
                    + "\") — strong indicator of tampered or stolen-certificate repackaged installer (Intel #6).";
            return hit;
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
