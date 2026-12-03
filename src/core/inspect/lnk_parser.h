#pragma once

#include "core/types.h"

#include <string>

namespace zeropup {

// Parse a Windows .lnk shortcut file for target path, arguments, and working directory.
LnkInfo inspectShortcut(const std::wstring &lnkPath);

// Replace the arguments string of an existing .lnk shortcut file (used to strip hijack URLs
// without deleting the user's browser shortcut, or to restore backed-up arguments).
bool setShortcutArguments(const std::wstring &lnkPath, const std::wstring &newArguments);

// Create a .lnk shortcut file (primarily used by automated tests).
bool createShortcut(
        const std::wstring &lnkPath, const std::wstring &targetPath, const std::wstring &arguments);

} // namespace zeropup
