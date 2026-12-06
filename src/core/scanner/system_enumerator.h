#pragma once

#include "core/types.h"

#include <string>
#include <vector>

namespace zeropup {

// Enumerates high-signal PUP & deep hijack locations across Windows:
// - Registry Run / RunOnce (HKU\<SID>, HKLM, WOW6432Node)
// - Startup folders (all active interactive users + All Users)
// - Task Scheduler 2.0 scheduled tasks
// - Windows services, svchost ServiceDll, registered & loaded kernel drivers
// - File system Minifilters (FltLib)
// - Device Class UpperFilters / LowerFilters (Disk, Volume, Keyboard, Mouse, Net, USB)
// - Winlogon (Shell/Userinit), AppInit_DLLs, AppCertDlls, Print\Monitors, IFEO
// - Per-user HKU COM CLSID overrides
// - Desktop / Taskbar / Start Menu .lnk shortcuts
// - Currently running user processes
std::vector<ScanTarget> enumerateQuickPupTargets();

// Live kernel driver & Minifilter enumeration helpers (also used for daemon telemetry & tests)
std::vector<ScanTarget> enumerateLoadedKernelDrivers();
std::vector<ScanTarget> enumerateMinifilterDrivers();

// Enumerate scannable files recursively under a custom directory (PE/script/shortcut files).
std::vector<ScanTarget> enumerateDirectoryTargets(const std::wstring &dirPath);

} // namespace zeropup
