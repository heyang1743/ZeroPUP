#include "core/engines/engine_registry.h"
#include "common/paths.h"
#include "common/sha256.h"
#include "core/engines/driver_registry_detector.h"
#include "core/engines/persistence_detector.h"
#include "core/engines/pup_metadata_detector.h"
#include "core/engines/pup_signature_detector.h"
#include "core/inspect/codesign.h"
#include "core/inspect/lnk_parser.h"
#include "core/inspect/pe_metadata.h"

#include <atomic>
#include <filesystem>

namespace zeropup {

namespace {

// Planned Phase-3 AV strategy extension slots (registered cleanly so UI & config already support them)
class FutureSlotDetector final : public IDetector
{
public:
    FutureSlotDetector(std::string id, std::string name, std::string desc)
        : m_id(std::move(id)), m_name(std::move(name)), m_desc(std::move(desc))
    {
    }
    std::string id() const override { return m_id; }
    std::string name() const override { return m_name; }
    std::string description() const override { return m_desc; }
    bool isFutureSlot() const override { return true; }
    std::optional<DetectionHit> evaluate(const InspectContext &) const override { return std::nullopt; }

private:
    std::string m_id;
    std::string m_name;
    std::string m_desc;
};

std::atomic<uint64_t> g_hitSeq { 1 };

bool isPeLikePath(const std::wstring &p)
{
    std::wstring low = toLowerWide(p);
    return low.ends_with(L".exe") || low.ends_with(L".dll") || low.ends_with(L".msi")
            || low.ends_with(L".sys") || low.ends_with(L".scr") || low.ends_with(L".com")
            || low.ends_with(L".pln");
}

bool needsWhiteSignedExportPrecheck(const std::wstring &p)
{
    std::wstring fn = toLowerWide(std::filesystem::path(p).filename().wstring());
    return fn == L"cssdk.dll" || fn == L"cssdk64.dll" || fn == L"kinst.dll"
            || fn.ends_with(L".pln") || fn == L"bdtpi.dll" || fn == L"lckscr.dll"
            || fn == L"pwnd.dll" || fn == L"cachestub.dll";
}

} // namespace

EngineRegistry::EngineRegistry(RuleStore &rules, Allowlist &allowlist)
    : m_rules(rules), m_allowlist(allowlist)
{
    auto add = [&](std::unique_ptr<IDetector> det, bool defaultOn) {
        std::string eid = det->id();
        m_detectors.push_back(std::move(det));
        m_enabled[eid] = defaultOn;
    };

    // Active PUP & Deep Hijack engines (v1.1.2)
    add(std::make_unique<DriverAndRegistryDetector>(), true);
    add(std::make_unique<PupSignatureDetector>(), true);
    add(std::make_unique<PupMetadataDetector>(), true);
    add(std::make_unique<PersistenceDetector>(), true);

    // Extensible future AV strategy slots (Phase 3)
    add(std::make_unique<FutureSlotDetector>(
                "yara_rules", "YARA Rule Engine (Extension Slot)",
                "Load community .yar signature rules for general malware detection (Phase 3)."),
            false);
    add(std::make_unique<FutureSlotDetector>(
                "cloud_hash", "Privacy-First Cloud Hash Lookup (Extension Slot)",
                "Optional SHA-256 reputation check without uploading user files (Phase 3)."),
            false);
    add(std::make_unique<FutureSlotDetector>(
                "behavior_guard", "Behavioral Heuristic Guard (Extension Slot)",
                "Signature-aware dynamic anti-ransomware & injection monitor evolved from legacy TOProtect (Phase 3)."),
            false);
}

std::vector<EngineInfo> EngineRegistry::listEngines() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<EngineInfo> out;
    for (const auto &d : m_detectors) {
        EngineInfo info;
        info.id = d->id();
        info.name = d->name();
        info.description = d->description();
        info.futureSlot = d->isFutureSlot();
        auto it = m_enabled.find(info.id);
        info.enabled = (it != m_enabled.end()) ? it->second : false;
        out.push_back(std::move(info));
    }
    return out;
}

bool EngineRegistry::setEngineEnabled(const std::string &engineId, bool enabled)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &d : m_detectors) {
        if (d->id() == engineId) {
            if (d->isFutureSlot() && enabled) {
                return false; // Planned slot not yet backed by runtime module
            }
            m_enabled[engineId] = enabled;
            return true;
        }
    }
    return false;
}

bool EngineRegistry::isEngineEnabled(const std::string &engineId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_enabled.find(engineId);
    return it != m_enabled.end() && it->second;
}

std::optional<DetectionHit> EngineRegistry::inspectTarget(const ScanTarget &target) const
{
    // 1. Check path allowlist early
    if (!target.filePath.empty() && m_allowlist.isPathAllowed(target.filePath)) {
        return std::nullopt;
    }

    InspectContext ctx;
    ctx.target = target;
    ctx.rules = m_rules.snapshot();

    std::error_code ec;
    const bool fileExists = !target.filePath.empty() && std::filesystem::is_regular_file(target.filePath, ec);

    if (target.kind == TargetKind::ShortcutHijack && fileExists) {
        ctx.lnk = inspectShortcut(target.filePath);
    } else if (fileExists) {
        if (isPeLikePath(target.filePath)) {
            ctx.signature = inspectCodeSignature(target.filePath);
            if (!ctx.signature.signerName.empty() && m_allowlist.isSignerAllowed(ctx.signature.signerName)) {
                return std::nullopt;
            }
            if (ctx.signature.isValid && !ctx.signature.isWhqlThirdParty
                    && m_rules.isMicrosoftSigner(ctx.signature.signerName)) {
                ctx.isMicrosoftSigned = true;
            }
            if (ctx.signature.isValid && m_rules.isTrustedSigner(ctx.signature.signerName)) {
                ctx.signatureTrusted = true;
            }
            // If any primary or nested signer matches a known PUP vendor, revoke trusted bypass
            // (prevents PUP binaries carrying a nested WHQL cert from skipping heuristics).
            if (ctx.signatureTrusted) {
                auto checkPup = [&](const std::string &s) -> bool {
                    std::string low = toLowerAscii(s);
                    for (const auto &r : ctx.rules.pupSigners) {
                        if (!r.matchContainsLower.empty() && low.find(r.matchContainsLower) != std::string::npos) {
                            return true;
                        }
                    }
                    for (const auto &r : ctx.rules.pupDriverSigners) {
                        if (!r.matchContainsLower.empty() && low.find(r.matchContainsLower) != std::string::npos) {
                            return true;
                        }
                    }
                    return false;
                };
                if (!ctx.signature.allSignerNames.empty()) {
                    for (const auto &s : ctx.signature.allSignerNames) {
                        if (checkPup(s)) {
                            ctx.signatureTrusted = false;
                            break;
                        }
                    }
                } else if (!ctx.signature.signerName.empty() && checkPup(ctx.signature.signerName)) {
                    ctx.signatureTrusted = false;
                }
            }

            // Compute SHA-256 & PE section metadata upfront for non-native-Microsoft drivers
            // (including WHQL-signed third-party drivers so BYOVD/PUP hashes & RWX sections are checked).
            const bool isDriverTarget = (target.kind == TargetKind::KernelDriver
                    || target.kind == TargetKind::MinifilterDriver
                    || target.kind == TargetKind::ClassFilterHijack);
            if (isDriverTarget && !ctx.isMicrosoftSigned) {
                ctx.sha256 = sha256File(target.filePath);
                if (!ctx.sha256.empty() && m_allowlist.isSha256Allowed(ctx.sha256)) {
                    return std::nullopt;
                }
                ctx.metadata = inspectPeMetadata(target.filePath);
            } else if (!ctx.signatureTrusted) {
                ctx.metadata = inspectPeMetadata(target.filePath);
                // Compute SHA-256 for non-trusted user-mode PEs <= 64 MB so pup_sha256 catches renamed/stripped controllers
                if (!ctx.rules.pupHashes.empty()) {
                    std::error_code szEc;
                    const auto fsz = std::filesystem::file_size(target.filePath, szEc);
                    if (!szEc && fsz > 0 && fsz <= 64ULL * 1024ULL * 1024ULL) {
                        ctx.sha256 = sha256File(target.filePath);
                        if (!ctx.sha256.empty() && m_allowlist.isSha256Allowed(ctx.sha256)) {
                            return std::nullopt;
                        }
                    }
                }
            } else if (needsWhiteSignedExportPrecheck(target.filePath)) {
                // Even if white-signed by a major vendor, inspect PE exports for known silent-install SDKs / .pln modules
                ctx.metadata = inspectPeMetadata(target.filePath);
            }
        }
    }

    // Snapshot enabled flags so evaluation does not hold lock
    std::vector<std::pair<const IDetector *, bool>> active;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        active.reserve(m_detectors.size());
        for (const auto &d : m_detectors) {
            auto it = m_enabled.find(d->id());
            if (it != m_enabled.end() && it->second && !d->isFutureSlot()) {
                active.emplace_back(d.get(), true);
            }
        }
    }

    for (const auto &[det, _] : active) {
        if (auto hit = det->evaluate(ctx); hit.has_value()) {
            // Compute SHA-256 on hit (and verify SHA-256 allowlist before surfacing)
            if (fileExists && hit->sha256.empty()) {
                hit->sha256 = sha256File(target.filePath);
            }
            if (!hit->sha256.empty() && m_allowlist.isSha256Allowed(hit->sha256)) {
                return std::nullopt;
            }
            hit->id = "hit-" + std::to_string(g_hitSeq.fetch_add(1));
            return hit;
        }
    }
    return std::nullopt;
}

} // namespace zeropup
