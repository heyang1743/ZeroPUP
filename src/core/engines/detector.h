#pragma once

#include "core/rules/rule_store.h"
#include "core/types.h"

#include <optional>
#include <string>

namespace zeropup {

struct InspectContext {
    ScanTarget target;
    SignatureInfo signature;
    PeMetadata metadata;
    LnkInfo lnk;
    std::string sha256;
    bool signatureTrusted = false;
    bool isMicrosoftSigned = false;
    RuleSnapshot rules;
};

// Extensible plugin interface for all PUP and future AV detection strategies
// (YARA, CloudHash, BehaviorGuard, etc.).
class IDetector
{
public:
    virtual ~IDetector() = default;

    virtual std::string id() const = 0;
    virtual std::string name() const = 0;
    virtual std::string description() const = 0;
    virtual bool isFutureSlot() const { return false; }

    virtual std::optional<DetectionHit> evaluate(const InspectContext &ctx) const = 0;
};

} // namespace zeropup
