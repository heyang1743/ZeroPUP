#pragma once

#include "core/engines/detector.h"

namespace zeropup {

class PupMetadataDetector final : public IDetector
{
public:
    std::string id() const override { return "pup_metadata"; }
    std::string name() const override { return "PUP Metadata & Footprint"; }
    std::string description() const override
    {
        return "Matches PE version metadata, downloader filenames, and known PUP install paths.";
    }
    std::optional<DetectionHit> evaluate(const InspectContext &ctx) const override;
};

} // namespace zeropup
