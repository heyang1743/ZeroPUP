#pragma once

#include "core/engines/detector.h"

namespace zeropup {

class PersistenceDetector final : public IDetector
{
public:
    std::string id() const override { return "persistence_hijack"; }
    std::string name() const override { return "Persistence & Hijack Detector"; }
    std::string description() const override
    {
        return "Detects PUP startup entries, respawn scheduled tasks/services, IFEO debuggers, and browser shortcut URL hijacks.";
    }
    std::optional<DetectionHit> evaluate(const InspectContext &ctx) const override;
};

} // namespace zeropup
