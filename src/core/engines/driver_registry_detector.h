#pragma once

#include "core/engines/detector.h"

namespace zeropup {

// Phase B (v1.1.2) Deep Defense Engine:
// - Golden Baseline verification for critical Windows OS drivers & svchost ServiceDlls
// - BYOVD (vulnerable signed driver SHA-256) & PUP kernel driver signer/name detection
// - Non-standard path kernel driver & Minifilter audit
// - Control\Class UpperFilters / LowerFilters hijack detection
// - Winlogon (Shell/Userinit), AppInit_DLLs, AppCertDlls, Print\Monitors hijack detection
// - Per-user HKU COM CLSID hijack detection
class DriverAndRegistryDetector final : public IDetector
{
public:
    std::string id() const override { return "driver_registry_guard"; }
    std::string name() const override { return "Driver & Deep Registry Hijack Guard"; }
    std::string description() const override
    {
        return "Audits kernel drivers, Minifilters, BYOVD hashes, ServiceDll, UpperFilters/LowerFilters, Winlogon, AppInit_DLLs, and COM CLSID hijacks.";
    }

    std::optional<DetectionHit> evaluate(const InspectContext &ctx) const override;
};

} // namespace zeropup
