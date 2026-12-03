#include "core/inspect/pe_metadata.h"
#include "common/paths.h"

#include <windows.h>

#include <cstdio>
#include <vector>

namespace zeropup {

namespace {

std::string queryVersionString(
        const void *data, WORD lang, WORD codePage, const wchar_t *key)
{
    wchar_t subBlock[128];
    std::swprintf(subBlock, 128, L"\\StringFileInfo\\%04x%04x\\%s", lang, codePage, key);
    wchar_t *val = nullptr;
    UINT len = 0;
    if (VerQueryValueW(data, subBlock, reinterpret_cast<void **>(&val), &len) && val && len > 0) {
        std::wstring ws(val, wcsnlen(val, len));
        return wideToUtf8(ws);
    }
    return {};
}

} // namespace

PeMetadata inspectPeMetadata(const std::wstring &filePath)
{
    PeMetadata meta;
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(filePath.c_str(), &dummy);
    if (sz == 0) {
        return meta;
    }

    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(filePath.c_str(), 0, sz, buf.data())) {
        return meta;
    }

    struct LangCodePage {
        WORD lang;
        WORD codePage;
    };

    LangCodePage *trans = nullptr;
    UINT transLen = 0;
    std::vector<LangCodePage> candidates;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                reinterpret_cast<void **>(&trans), &transLen)
            && trans && transLen >= sizeof(LangCodePage)) {
        size_t count = transLen / sizeof(LangCodePage);
        for (size_t i = 0; i < count; ++i) {
            candidates.push_back(trans[i]);
        }
    }
    // Common fallbacks (US English Unicode, Chinese Simplified Unicode)
    candidates.push_back({ 0x0409, 0x04B0 });
    candidates.push_back({ 0x0804, 0x04B0 });

    auto fetchAny = [&](const wchar_t *key) -> std::string {
        for (const auto &lc : candidates) {
            std::string s = queryVersionString(buf.data(), lc.lang, lc.codePage, key);
            if (!s.empty()) {
                return s;
            }
        }
        return {};
    };

    meta.companyName = fetchAny(L"CompanyName");
    meta.productName = fetchAny(L"ProductName");
    meta.fileDescription = fetchAny(L"FileDescription");
    meta.originalFilename = fetchAny(L"OriginalFilename");
    meta.fileVersion = fetchAny(L"FileVersion");
    meta.hasVersionInfo = !meta.companyName.empty() || !meta.productName.empty()
            || !meta.fileDescription.empty() || !meta.originalFilename.empty();
    return meta;
}

} // namespace zeropup
