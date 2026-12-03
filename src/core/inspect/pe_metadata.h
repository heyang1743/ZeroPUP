#pragma once

#include "core/types.h"

#include <string>

namespace zeropup {

// Read PE VS_VERSION_INFO string metadata (CompanyName, ProductName, FileDescription, OriginalFilename).
PeMetadata inspectPeMetadata(const std::wstring &filePath);

} // namespace zeropup
