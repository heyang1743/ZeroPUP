#pragma once

namespace zeropup {

struct SystemHardeningStatus {
    bool hvciEnabled = false;            // Memory Integrity / Hypervisor-Protected Code Integrity
    bool secureBootEnabled = false;      // UEFI Secure Boot active
    bool ucpdPresent = false;            // Windows UserChoice Protection Driver (UCPD.sys) installed
    bool ucpdEnabled = false;            // UCPD.sys Start != SERVICE_DISABLED (4)
    bool credentialGuardEnabled = false; // VBS Credential Guard (LSAISO in VTL 1)
    bool lsaRunAsPplEnabled = false;     // LSA Protection (RunAsPPL = 1 or 2)
};

// Pure read-only audit of Windows native kernel/hardware anti-tamper baselines.
// Safe to call from both LocalSystem service and non-elevated user processes.
SystemHardeningStatus querySystemHardeningStatus();

} // namespace zeropup
