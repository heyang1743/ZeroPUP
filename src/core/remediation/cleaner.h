#pragma once

#include "core/remediation/quarantine.h"
#include "core/types.h"

#include <string>

namespace zeropup {

struct RemediationResult {
    bool success = false;
    std::string hitId;
    std::string summary;
    std::string quarantineId;
};

// Executes ordered atomic cleanup for a PUP DetectionHit:
// 1. Terminate matching processes (by exact image path / PID)
// 2. Remove persistence (scheduled task / service / Run value / IFEO / repair .lnk args)
// 3. Quarantine the underlying binary into the reversible vault
class Cleaner
{
public:
    explicit Cleaner(QuarantineVault &vault);

    RemediationResult remediate(const DetectionHit &hit);

private:
    QuarantineVault &m_vault;
};

} // namespace zeropup
