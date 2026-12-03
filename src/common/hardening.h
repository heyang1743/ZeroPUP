#pragma once

namespace zeropup {

// Apply process-level security mitigations (safe DLL search paths, Heap termination,
// image load mitigation where compatible with Win32/Slint).
bool applyProcessHardening();

// Enable SeDebugPrivilege when running elevated so process paths can be queried reliably.
bool enableDebugPrivilege();

// Returns true if current process runs with Administrator token elevation.
bool isProcessElevated();

} // namespace zeropup
