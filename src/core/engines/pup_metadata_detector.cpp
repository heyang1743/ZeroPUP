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

bool hasExportContaining(const std::vector<std::string> &exportsLower, const std::string &needleLower)
{
    for (const auto &e : exportsLower) {
        if (e == needleLower || e.find(needleLower) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool isHeheshieldModuleName(const std::string &fnLower)
{
    return fnLower == "tpihub.pln" || fnLower == "runext.pln" || fnLower == "wsadd.pln"
            || fnLower == "bdtpi.dll" || fnLower == "lckscr.dll" || fnLower == "pwnd.dll"
            || fnLower == "cachestub.dll";
}

bool hasHeheshieldCompanionOrAnchor(const std::filesystem::path &filePath, const std::string &fnLower)
{
    // Unique .pln promo plugin filenames are unambiguous on their own
    if (fnLower == "tpihub.pln" || fnLower == "runext.pln" || fnLower == "wsadd.pln") {
        return true;
    }
    std::error_code ec;
    if (filePath.has_parent_path() && std::filesystem::is_directory(filePath.parent_path(), ec)) {
        static constexpr const wchar_t *kAllianceModules[] = {
            L"tpihub.pln", L"runext.pln", L"wsadd.pln", L"bdtpi.dll",
            L"lckscr.dll", L"pwnd.dll", L"cachestub.dll"
        };
        int presentCount = 0;
        for (const wchar_t *mod : kAllianceModules) {
            if (std::filesystem::is_regular_file(filePath.parent_path() / mod, ec)) {
                ++presentCount;
            }
        }
        if (presentCount >= 2) {
            return true;
        }
    }
    // Check known alliance roaming config anchors
    const std::wstring appData = expandEnvVars(L"%APPDATA%");
    if (!appData.empty() && appData != L"%APPDATA%") {
        const std::filesystem::path base(appData);
        if (std::filesystem::is_directory(base / L"cdheheyoudun", ec)
                || std::filesystem::is_directory(base / L"DXRepairData", ec)
                || std::filesystem::is_directory(base / L"tjch", ec)) {
            return true;
        }
    }
    return false;
}

} // namespace

std::optional<DetectionHit> PupMetadataDetector::evaluate(const InspectContext &ctx) const
{
    if (ctx.target.filePath.empty()) {
        return std::nullopt;
    }

    std::filesystem::path p(ctx.target.filePath);
    const std::string fullPathLower = toLowerAscii(wideToUtf8(ctx.target.filePath));
    const std::string fileNameLower = toLowerAscii(wideToUtf8(p.filename().wstring()));
    const std::string cmdLower = toLowerAscii(wideToUtf8(ctx.target.commandLine));

    // 1. White-signed promo SDK export-table penetration & Heheshield .pln matrix (Intel #6 / #7 / #8)
    // Runs BEFORE signatureTrusted bypass AND before generic context_override_rules so export-verified hits carry exact SDK evidence.
    {
        const bool isQihuSdk = (fileNameLower == "cssdk.dll" || fileNameLower == "cssdk64.dll");
        const bool inOfficial360Dir = (fullPathLower.find("\\360\\") != std::string::npos
                || fullPathLower.find("\\360safe\\") != std::string::npos
                || fullPathLower.find("\\360se\\") != std::string::npos
                || fullPathLower.find("\\360chrome\\") != std::string::npos);
        if (isQihuSdk && !inOfficial360Dir
                && (hasExportContaining(ctx.metadata.exportNamesLower, "installhuabao")
                        || hasExportContaining(ctx.metadata.exportNamesLower, "installbrowsercore")
                        || hasExportContaining(ctx.metadata.exportNamesLower, "installbrowser")
                        || hasExportContaining(ctx.metadata.exportNamesLower, "launchhuabao"))) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = "PUP.Sdk.WhiteSignedSilentInstaller";
            hit.ruleName = "White-Signed 360 Huabao/Browser Silent Install SDK";
            hit.engineName = name();
            hit.category = "downloader";
            hit.severity = Severity::High;
            hit.displayName = ctx.target.displayName.empty() ? wideToUtf8(p.filename().wstring()) : ctx.target.displayName;
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "360 silent installer SDK (" + fileNameLower
                    + ") exposes InstallHuabao/InstallBrowser exports outside official 360 installation directory (Intel #6/#8).";
            return hit;
        }

        const bool isKingsoftSdk = (fileNameLower == "kinst.dll");
        const bool inOfficialKingsoftDir = (fullPathLower.find("\\kingsoft\\") != std::string::npos
                || fullPathLower.find("\\duba\\") != std::string::npos
                || fullPathLower.find("\\ijinshan\\") != std::string::npos);
        if (isKingsoftSdk && !inOfficialKingsoftDir
                && hasExportContaining(ctx.metadata.exportNamesLower, "installex")) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = "PUP.Sdk.WhiteSignedSilentInstaller";
            hit.ruleName = "White-Signed Kingsoft Silent Install SDK (kinst.dll)";
            hit.engineName = name();
            hit.category = "downloader";
            hit.severity = Severity::High;
            hit.displayName = ctx.target.displayName.empty() ? wideToUtf8(p.filename().wstring()) : ctx.target.displayName;
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "Kingsoft silent promotion module (kinst.dll) exposes InstallEx export outside official Kingsoft/Duba directory (Intel #8).";
            return hit;
        }

        // Cross-brand Heheshield / Youwang / Tianjinch .pln promo plugin matrix (penetrates valid company certs)
        if (isHeheshieldModuleName(fileNameLower) && hasHeheshieldCompanionOrAnchor(p, fileNameLower)) {
            DetectionHit hit;
            hit.targetKind = ctx.target.kind;
            hit.ruleId = "PUP.Bundle.HeheshieldPluginMatrix";
            hit.ruleName = "Heheshield Multi-Channel Silent Promo Plugin Matrix";
            hit.engineName = name();
            hit.category = "adware";
            hit.severity = Severity::High;
            hit.displayName = ctx.target.displayName.empty() ? wideToUtf8(p.filename().wstring()) : ctx.target.displayName;
            hit.filePath = ctx.target.filePath;
            hit.location = ctx.target.extraLocation;
            hit.valueName = ctx.target.extraValueName;
            hit.signerName = ctx.signature.signerName;
            hit.signatureValid = ctx.signature.isValid;
            hit.sha256 = ctx.sha256;
            hit.pid = ctx.target.pid;
            hit.evidence = "Matched Heheshield/Youwang/Tianjinch cloud-controlled promo plugin '" + fileNameLower
                    + "' with co-located alliance module or config anchor (Intel #7).";
            return hit;
        }
    }

    // 1.5. Context-override rules (runs BEFORE signatureTrusted bypass to catch white-signed
    //      bundled silent adware/installers placed inside PUP Ad/ directories)
    for (const auto &rule : ctx.rules.contextOverrides) {
        std::string pathHit = findAnyMatch(fullPathLower, rule.pathContainsLower);
        if (pathHit.empty()) {
            continue;
        }
        std::string fnHit = findAnyMatch(fileNameLower, rule.filenameContainsLower);
        std::string cmdHit = findAnyMatch(cmdLower, rule.commandContainsLower);
        if (!fnHit.empty() || !cmdHit.empty()) {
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
            hit.evidence = "Context override matched path \"" + pathHit + "\" + "
                    + (!fnHit.empty() ? ("filename \"" + fnHit + "\"") : ("command \"" + cmdHit + "\""))
                    + " (" + rule.reason + ")";
            return hit;
        }
    }

    if (ctx.signatureTrusted) {
        return std::nullopt;
    }

    // 1.8. Synaptics PE RCDATA file-infector worm (Intel #2 — lossless restoration supported via EXERESX)
    if (!ctx.isMicrosoftSigned && ctx.metadata.isSynapticsInfected) {
        DetectionHit hit;
        hit.targetKind = ctx.target.kind;
        hit.ruleId = "PUP.Infector.SynapticsRcdata";
        hit.ruleName = "Synaptics PE RCDATA Infector (Lossless Repair Supported)";
        hit.engineName = name();
        hit.category = "infector";
        hit.severity = Severity::High;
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
        hit.evidence = "Matched Synaptics triple PE RT_RCDATA fingerprint (DESCRIPTION + valid embedded PE EXERESX + EXEVSNX="
                + (ctx.metadata.synapticsVersion.empty() ? "?" : ctx.metadata.synapticsVersion)
                + "). Clean original executable will be losslessly extracted and restored.";
        return hit;
    }

    // 2. UPX-packed + whitespace-disguised VersionInfo heuristic (catches HaoZipMgr.dll / RCMangeMonitor style controllers)
    if (!ctx.isMicrosoftSigned && ctx.metadata.hasUpxSection && ctx.metadata.hasBlankDisguisedVersionInfo) {
        DetectionHit hit;
        hit.targetKind = ctx.target.kind;
        hit.ruleId = "PUP.Heuristic.PackedDisguisedModule";
        hit.ruleName = "UPX-Packed Binary with Whitespace-Disguised VersionInfo";
        hit.engineName = name();
        hit.category = "rootkit";
        hit.severity = Severity::High;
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
        hit.evidence = "Non-trusted PE uses UPX packing (UPX0/UPX1) combined with blank/whitespace-padded "
                       "OriginalFilename/FileDescription disguise (typical of aggressive PUP kernel controllers).";
        return hit;
    }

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
