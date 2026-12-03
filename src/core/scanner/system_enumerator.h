#pragma once

#include "core/types.h"

#include <string>
#include <vector>

namespace zeropup {

// Enumerates high-signal PUP locations across Windows in a few milliseconds/seconds:
// - Registry Run / RunOnce (HKCU, HKLM, WOW6432Node)
// - Startup folders (User + All Users)
// - Task Scheduler 2.0 scheduled tasks
// - Non-Microsoft / third-party Windows services
// - IFEO Debugger hijacks
// - Desktop / Taskbar / Start Menu .lnk shortcuts
// - Currently running user processes
std::vector<ScanTarget> enumerateQuickPupTargets();

// Enumerate scannable files recursively under a custom directory (PE/script/shortcut files).
std::vector<ScanTarget> enumerateDirectoryTargets(const std::wstring &dirPath);

} // namespace zeropup
