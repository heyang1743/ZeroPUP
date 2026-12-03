#pragma once

#include "core/engines/detector.h"

namespace zeropup {

class PupSignatureDetector final : public IDetector
{
public:
    std::string id() const override { return "pup_signature"; }
    std::string name() const override { return "PUP Signer Reputation"; }
    std::string description() const override
    {
        return "Matches Authenticode signer certificates against external PUP publisher rules.";
    }
    std::optional<DetectionHit> evaluate(const InspectContext &ctx) const override;
};

} // namespace zeropup
