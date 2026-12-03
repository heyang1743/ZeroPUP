#pragma once

#include "core/engines/detector.h"
#include "core/remediation/allowlist.h"
#include "core/rules/rule_store.h"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace zeropup {

class EngineRegistry
{
public:
    EngineRegistry(RuleStore &rules, Allowlist &allowlist);

    std::vector<EngineInfo> listEngines() const;
    bool setEngineEnabled(const std::string &engineId, bool enabled);
    bool isEngineEnabled(const std::string &engineId) const;

    // Evaluate a ScanTarget across all active detectors, applying allowlist and trusted-signer short-circuits.
    std::optional<DetectionHit> inspectTarget(const ScanTarget &target) const;

private:
    RuleStore &m_rules;
    Allowlist &m_allowlist;
    mutable std::mutex m_mutex;
    std::vector<std::unique_ptr<IDetector>> m_detectors;
    std::unordered_map<std::string, bool> m_enabled;
};

} // namespace zeropup
