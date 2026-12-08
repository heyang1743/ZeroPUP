#include "core/inspect/pe_metadata.h"
#include "core/inspect/pe_rcdata.h"
#include "common/paths.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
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

bool isAllWhitespace(const std::string &s)
{
    for (unsigned char c : s) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            return false;
        }
    }
    return true;
}

bool hasBlankDisguisedFields(const PeMetadata &meta)
{
    if (!meta.originalFilename.empty()) {
        std::string low = toLowerAscii(meta.originalFilename);
        std::string stem = low;
        for (const char *ext : { ".dll", ".exe", ".sys", ".ocx", ".scr" }) {
            std::string e(ext);
            if (stem.size() >= e.size() && stem.compare(stem.size() - e.size(), e.size(), e) == 0) {
                stem.erase(stem.size() - e.size());
                break;
            }
        }
        // Catches whitespace-padded disguise like "                              .dll"
        if (isAllWhitespace(stem)) {
            return true;
        }
    }
    if (meta.fileDescription.size() >= 4 && isAllWhitespace(meta.fileDescription)) {
        return true;
    }
    return false;
}

void inspectPeSections(const std::wstring &filePath, PeMetadata &meta)
{
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return;
    }

    BYTE hdr[8192] = {};
    DWORD bytesRead = 0;
    const BOOL ok = ReadFile(hFile, hdr, sizeof(hdr), &bytesRead, nullptr);
    CloseHandle(hFile);
    if (!ok || bytesRead < sizeof(IMAGE_DOS_HEADER)) {
        return;
    }

    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40) {
        return;
    }

    const DWORD peOff = static_cast<DWORD>(dos->e_lfanew);
    if (peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > bytesRead) {
        return;
    }

    DWORD peSig = 0;
    std::memcpy(&peSig, hdr + peOff, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) {
        return;
    }

    IMAGE_FILE_HEADER fh {};
    std::memcpy(&fh, hdr + peOff + sizeof(DWORD), sizeof(fh));

    const DWORD secOff = peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
    const WORD nSec = std::min<WORD>(fh.NumberOfSections, 96);
    constexpr DWORD kRwxMask = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;

    for (WORD i = 0; i < nSec; ++i) {
        const DWORD off = secOff + static_cast<DWORD>(i) * sizeof(IMAGE_SECTION_HEADER);
        if (off + sizeof(IMAGE_SECTION_HEADER) > bytesRead) {
            break;
        }
        IMAGE_SECTION_HEADER sh {};
        std::memcpy(&sh, hdr + off, sizeof(sh));

        size_t nameLen = 0;
        while (nameLen < IMAGE_SIZEOF_SHORT_NAME && sh.Name[nameLen] != 0) {
            ++nameLen;
        }
        std::string secName = toLowerAscii(std::string(reinterpret_cast<const char *>(sh.Name), nameLen));
        if (secName == "upx0" || secName == "upx1" || secName == "upx2"
                || secName == ".upx0" || secName == ".upx1") {
            meta.hasUpxSection = true;
        }
        if ((sh.Characteristics & kRwxMask) == kRwxMask) {
            meta.hasRwxSection = true;
        }
    }
}

} // namespace

PeMetadata inspectPeMetadata(const std::wstring &filePath)
{
    PeMetadata meta;
    inspectPeSections(filePath, meta);
    inspectPeExportsAndSynaptics(filePath, meta);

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
    if (meta.hasVersionInfo) {
        meta.hasBlankDisguisedVersionInfo = hasBlankDisguisedFields(meta);
    }
    return meta;
}

} // namespace zeropup
