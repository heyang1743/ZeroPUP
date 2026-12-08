#include "core/engines/persistence_detector.h"
#include "common/paths.h"

#include <cstring>
#include <filesystem>

namespace zeropup {

std::optional<DetectionHit> PersistenceDetector::evaluate(const InspectContext &ctx) const
{
    // 1. Browser shortcut hijack (.lnk targeting a known browser with promotional URL args)
    if (ctx.target.kind == TargetKind::ShortcutHijack && ctx.lnk.valid) {
        std::filesystem::path targetP(ctx.lnk.targetPath);
        const std::string targetNameLower = toLowerAscii(wideToUtf8(targetP.filename().wstring()));
        const std::string argsLower = toLowerAscii(wideToUtf8(ctx.lnk.arguments));

        bool isProtectedBrowser = false;
        for (const auto &b : ctx.rules.protectedBrowsersLower) {
            if (targetNameLower == b) {
                isProtectedBrowser = true;
                break;
            }
        }

        if (isProtectedBrowser && !argsLower.empty()) {
            for (const auto &pat : ctx.rules.suspiciousArgPatternsLower) {
                if (argsLower.find(pat) != std::string::npos) {
                    DetectionHit hit;
                    hit.targetKind = TargetKind::ShortcutHijack;
                    hit.ruleId = "PUP.Hijack.BrowserShortcut";
                    hit.ruleName = "Browser Shortcut Homepage Hijack";
                    hit.engineName = name();
                    hit.category = "hijack";
                    hit.severity = Severity::High;
                    hit.displayName = ctx.target.displayName;
                    hit.filePath = ctx.target.filePath; // The .lnk file itself
                    hit.location = ctx.target.filePath;
                    hit.originalArgs = ctx.lnk.arguments;
                    hit.evidence = "Browser shortcut (" + targetNameLower
                            + ") carries injected launch arguments matching \"" + pat + "\": "
                            + wideToUtf8(ctx.lnk.arguments);
                    return hit;
                }
            }
        }
        return std::nullopt;
    }

    // 2. IFEO Debugger hijack (only flag when debugger binary is not trusted Microsoft signed)
    if (ctx.target.kind == TargetKind::IfeoHijack) {
        if (ctx.signatureTrusted) {
            return std::nullopt;
        }
        DetectionHit hit;
        hit.targetKind = TargetKind::IfeoHijack;
        hit.ruleId = "PUP.Hijack.IFEO";
        hit.ruleName = "Image File Execution Options Debugger Hijack";
        hit.engineName = name();
        hit.category = "hijack";
        hit.severity = Severity::High;
        hit.displayName = ctx.target.displayName;
        hit.filePath = ctx.target.filePath;
        hit.location = ctx.target.extraLocation;
        hit.valueName = ctx.target.extraValueName;
        hit.signerName = ctx.signature.signerName;
        hit.signatureValid = ctx.signature.isValid;
        hit.sha256 = ctx.sha256;
        hit.evidence = "Untrusted IFEO Debugger redirects " + ctx.target.displayName
                + " -> " + wideToUtf8(ctx.target.commandLine);
        return hit;
    }

    // 3. Registry Run / Scheduled Task / Windows Service name & command patterns
    if (ctx.target.kind == TargetKind::RegistryRun
            || ctx.target.kind == TargetKind::ScheduledTask
            || ctx.target.kind == TargetKind::WindowsService) {
        const std::string nameLower = toLowerAscii(ctx.target.displayName);
        const std::string cmdLower = toLowerAscii(wideToUtf8(ctx.target.commandLine));
        const std::string locLower = toLowerAscii(wideToUtf8(ctx.target.extraLocation));

        // 3a. LOLBin Fake-Media Heuristic (Intel #6 — runs BEFORE signatureTrusted because rundll32/regsvr32 are MS-signed!)
        if ((ctx.target.kind == TargetKind::ScheduledTask || ctx.target.kind == TargetKind::RegistryRun)
                && (cmdLower.find("rundll32") != std::string::npos || cmdLower.find("regsvr32") != std::string::npos)) {
            static constexpr const char *kDropDirs[] = {
                "\\appdata\\", "\\programdata\\", "\\temp\\", "\\tmp\\", "\\users\\public\\"
            };
            static constexpr const char *kFakeMediaExts[] = {
                ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".dat", ".tmp"
            };
            bool hasDropDir = false;
            for (const char *d : kDropDirs) {
                if (cmdLower.find(d) != std::string::npos) {
                    hasDropDir = true;
                    break;
                }
            }
            if (hasDropDir) {
                std::string matchedExt;
                for (const char *ext : kFakeMediaExts) {
                    size_t pos = cmdLower.find(ext);
                    while (pos != std::string::npos) {
                        size_t after = pos + std::strlen(ext);
                        if (after == cmdLower.size() || cmdLower[after] == ',' || cmdLower[after] == ' '
                                || cmdLower[after] == '"' || cmdLower[after] == '\'' || cmdLower[after] == '\t') {
                            matchedExt = ext;
                            break;
                        }
                        pos = cmdLower.find(ext, after);
                    }
                    if (!matchedExt.empty()) break;
                }
                if (!matchedExt.empty()) {
                    DetectionHit hit;
                    hit.targetKind = ctx.target.kind;
                    hit.ruleId = "HIJACK.Task.Rundll32FakeMedia";
                    hit.ruleName = "LOLBin Persistence Executing Disguised Media/Data File";
                    hit.engineName = name();
                    hit.category = "persistence";
                    hit.severity = Severity::High;
                    hit.displayName = ctx.target.displayName;
                    hit.filePath = ctx.target.filePath;
                    hit.location = ctx.target.extraLocation;
                    hit.valueName = ctx.target.extraValueName;
                    hit.signerName = ctx.signature.signerName;
                    hit.signatureValid = ctx.signature.isValid;
                    hit.sha256 = ctx.sha256;
                    hit.evidence = "Scheduled task / startup invokes rundll32/regsvr32 on disguised '"
                            + matchedExt + "' file in user/temp directory (Backdoor/Kantu LOLBin pattern, Intel #6): "
                            + wideToUtf8(ctx.target.commandLine);
                    return hit;
                }
            }
        }

        // 3b. White-signed stealth promo command-line traps (hidden WPS DAU faking / Heheshield silent runner)
        if (cmdLower.find("/startup_source=mengfan1") != std::string::npos
                || cmdLower.find("--dll runext.pln") != std::string::npos) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = "PUP.Persist.StealthPromoRunner";
            hit.ruleName = "Stealth Traffic-Faking / Silent Promo Runner Persistence";
            hit.engineName = name();
            hit.category = "persistence";
            hit.severity = Severity::High;
            hit.displayName = ctx.target.displayName;
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.evidence = "Persistence command matches verified hidden promo/DAU-faking switch (Intel #6/#7): "
                    + wideToUtf8(ctx.target.commandLine);
            return hit;
        }

        if (ctx.signatureTrusted) {
            return std::nullopt;
        }

        for (const auto &rule : ctx.rules.persistencePatterns) {
            std::string matched;
            for (const auto &n : rule.nameContainsLower) {
                if (nameLower.find(n) != std::string::npos || locLower.find(n) != std::string::npos) {
                    matched = "name:" + n;
                    break;
                }
            }
            if (matched.empty()) {
                for (const auto &c : rule.commandContainsLower) {
                    if (cmdLower.find(c) != std::string::npos) {
                        matched = "command:" + c;
                        break;
                    }
                }
            }
            if (!matched.empty()) {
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
                hit.evidence = "Persistence entry matched " + matched + " (" + rule.reason + ")";
                return hit;
            }
        }
    }

    return std::nullopt;
}

} // namespace zeropup
