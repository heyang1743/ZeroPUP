#pragma once

#include "core/types.h"

#include <string>

namespace zeropup {

// Offline Authenticode verification (embedded signature + Windows system catalog fallback)
// using WinVerifyTrust + CryptQueryObject. Never makes network calls (WTD_CACHE_ONLY_URL_RETRIEVAL).
SignatureInfo inspectCodeSignature(const std::wstring &filePath);

} // namespace zeropup
