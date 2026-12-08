#include "core/inspect/pe_rcdata.h"
#include "common/paths.h"

#include <windows.h>

#include <algorithm>
#include <cstring>

namespace zeropup {

namespace {

struct PeView {
    const uint8_t *data = nullptr;
    size_t size = 0;
    const IMAGE_SECTION_HEADER *sections = nullptr;
    WORD numSections = 0;
    IMAGE_DATA_DIRECTORY exportDir {};
    IMAGE_DATA_DIRECTORY resourceDir {};
    bool valid = false;
};

PeView parsePeHeaders(const uint8_t *data, size_t size)
{
    PeView v;
    if (!data || size < sizeof(IMAGE_DOS_HEADER) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)) {
        return v;
    }
    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40) {
        return v;
    }
    const size_t peOff = static_cast<size_t>(static_cast<uint32_t>(dos->e_lfanew));
    if (peOff > size || size - peOff < sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD)) {
        return v;
    }
    DWORD peSig = 0;
    std::memcpy(&peSig, data + peOff, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) {
        return v;
    }

    const auto *fh = reinterpret_cast<const IMAGE_FILE_HEADER *>(data + peOff + sizeof(DWORD));
    const size_t optOff = peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (fh->SizeOfOptionalHeader < sizeof(WORD) || optOff + fh->SizeOfOptionalHeader > size) {
        return v;
    }
    const size_t secOff = optOff + fh->SizeOfOptionalHeader;
    const WORD nSec = std::min<WORD>(fh->NumberOfSections, 96);
    if (secOff + static_cast<size_t>(nSec) * sizeof(IMAGE_SECTION_HEADER) > size) {
        return v;
    }

    WORD optMagic = 0;
    std::memcpy(&optMagic, data + optOff, sizeof(optMagic));
    if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC
            && fh->SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)) {
        const auto *opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32 *>(data + optOff);
        const DWORD numRvas = std::min<DWORD>(opt->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        const size_t availBytes = fh->SizeOfOptionalHeader - offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
        const DWORD safeDirs = std::min<DWORD>(numRvas, static_cast<DWORD>(availBytes / sizeof(IMAGE_DATA_DIRECTORY)));
        if (IMAGE_DIRECTORY_ENTRY_EXPORT < safeDirs) {
            v.exportDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        }
        if (IMAGE_DIRECTORY_ENTRY_RESOURCE < safeDirs) {
            v.resourceDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
            && fh->SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)) {
        const auto *opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64 *>(data + optOff);
        const DWORD numRvas = std::min<DWORD>(opt->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        const size_t availBytes = fh->SizeOfOptionalHeader - offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
        const DWORD safeDirs = std::min<DWORD>(numRvas, static_cast<DWORD>(availBytes / sizeof(IMAGE_DATA_DIRECTORY)));
        if (IMAGE_DIRECTORY_ENTRY_EXPORT < safeDirs) {
            v.exportDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        }
        if (IMAGE_DIRECTORY_ENTRY_RESOURCE < safeDirs) {
            v.resourceDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
        }
    } else {
        return v;
    }

    v.data = data;
    v.size = size;
    v.sections = reinterpret_cast<const IMAGE_SECTION_HEADER *>(data + secOff);
    v.numSections = nSec;
    v.valid = true;
    return v;
}

bool rvaToFileOffset(const PeView &v, uint32_t rva, size_t &outOff)
{
    if (!v.valid || rva == 0) return false;
    for (WORD i = 0; i < v.numSections; ++i) {
        const auto &sec = v.sections[i];
        const uint32_t va = sec.VirtualAddress;
        const uint32_t span = std::max<uint32_t>(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t delta = rva - va;
            if (delta < sec.SizeOfRawData && static_cast<size_t>(sec.PointerToRawData) + delta < v.size) {
                outOff = static_cast<size_t>(sec.PointerToRawData) + delta;
                return true;
            }
            return false;
        }
    }
    // Fallback for header RVAs
    if (rva < v.size) {
        outOff = rva;
        return true;
    }
    return false;
}

void parseExports(const PeView &v, PeMetadata &meta)
{
    if (v.exportDir.VirtualAddress == 0 || v.exportDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return;
    }
    size_t expOff = 0;
    if (!rvaToFileOffset(v, v.exportDir.VirtualAddress, expOff)
            || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > v.size) {
        return;
    }
    IMAGE_EXPORT_DIRECTORY exp {};
    std::memcpy(&exp, v.data + expOff, sizeof(exp));
    if (exp.NumberOfNames == 0 || exp.AddressOfNames == 0) {
        return;
    }

    size_t namesOff = 0;
    if (!rvaToFileOffset(v, exp.AddressOfNames, namesOff)) {
        return;
    }

    const uint32_t limit = std::min<uint32_t>(exp.NumberOfNames, 256u);
    if (namesOff + static_cast<size_t>(limit) * sizeof(uint32_t) > v.size) {
        return;
    }

    meta.exportNamesLower.reserve(limit);
    for (uint32_t i = 0; i < limit; ++i) {
        uint32_t nameRva = 0;
        std::memcpy(&nameRva, v.data + namesOff + static_cast<size_t>(i) * sizeof(uint32_t), sizeof(nameRva));
        size_t strOff = 0;
        if (!rvaToFileOffset(v, nameRva, strOff) || strOff >= v.size) {
            continue;
        }
        size_t maxLen = std::min<size_t>(128, v.size - strOff);
        size_t len = 0;
        while (len < maxLen && v.data[strOff + len] != 0) {
            ++len;
        }
        if (len > 0) {
            std::string fn(reinterpret_cast<const char *>(v.data + strOff), len);
            meta.exportNamesLower.push_back(toLowerAscii(fn));
        }
    }
}

struct RcdataSpan {
    const uint8_t *ptr = nullptr;
    size_t len = 0;
};

struct SynapticsResources {
    RcdataSpan description;
    RcdataSpan exeresx;
    RcdataSpan exevsnx;
};

bool readResDirNameLower(const PeView &v, size_t rsrcBase, uint32_t nameOffsetField, std::string &outLower)
{
    if ((nameOffsetField & IMAGE_RESOURCE_NAME_IS_STRING) == 0) {
        return false;
    }
    const size_t rel = nameOffsetField & 0x7FFFFFFFu;
    if (rsrcBase + rel + sizeof(WORD) > v.size) {
        return false;
    }
    WORD charCount = 0;
    std::memcpy(&charCount, v.data + rsrcBase + rel, sizeof(charCount));
    if (charCount == 0 || charCount > 64) {
        return false;
    }
    const size_t bytesLen = static_cast<size_t>(charCount) * sizeof(wchar_t);
    if (rsrcBase + rel + sizeof(WORD) + bytesLen > v.size) {
        return false;
    }
    std::wstring ws(charCount, L'\0');
    std::memcpy(ws.data(), v.data + rsrcBase + rel + sizeof(WORD), bytesLen);
    outLower = toLowerAscii(wideToUtf8(ws));
    return true;
}

bool resolveFirstDataLeaf(const PeView &v, size_t rsrcBase, uint32_t offsetToData, RcdataSpan &outSpan, int depth)
{
    if (depth > 3) return false;
    if ((offsetToData & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0) {
        const size_t subOff = rsrcBase + (offsetToData & 0x7FFFFFFFu);
        if (subOff + sizeof(IMAGE_RESOURCE_DIRECTORY) > v.size) return false;
        IMAGE_RESOURCE_DIRECTORY dir {};
        std::memcpy(&dir, v.data + subOff, sizeof(dir));
        const uint32_t total = std::min<uint32_t>(
                static_cast<uint32_t>(dir.NumberOfNamedEntries) + static_cast<uint32_t>(dir.NumberOfIdEntries),
                64u);
        const size_t entriesOff = subOff + sizeof(IMAGE_RESOURCE_DIRECTORY);
        if (entriesOff + static_cast<size_t>(total) * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > v.size) {
            return false;
        }
        for (uint32_t i = 0; i < total; ++i) {
            IMAGE_RESOURCE_DIRECTORY_ENTRY ent {};
            std::memcpy(&ent, v.data + entriesOff + static_cast<size_t>(i) * sizeof(ent), sizeof(ent));
            if (resolveFirstDataLeaf(v, rsrcBase, ent.OffsetToData, outSpan, depth + 1)) {
                return true;
            }
        }
        return false;
    }

    const size_t leafOff = rsrcBase + (offsetToData & 0x7FFFFFFFu);
    if (leafOff + sizeof(IMAGE_RESOURCE_DATA_ENTRY) > v.size) return false;
    IMAGE_RESOURCE_DATA_ENTRY leaf {};
    std::memcpy(&leaf, v.data + leafOff, sizeof(leaf));
    if (leaf.Size == 0 || leaf.Size > 128u * 1024u * 1024u) return false;

    size_t fileOff = 0;
    if (!rvaToFileOffset(v, leaf.OffsetToData, fileOff)) return false;
    if (fileOff + leaf.Size > v.size) return false;

    outSpan.ptr = v.data + fileOff;
    outSpan.len = leaf.Size;
    return true;
}

bool findSynapticsResources(const PeView &v, SynapticsResources &out)
{
    if (v.resourceDir.VirtualAddress == 0 || v.resourceDir.Size < sizeof(IMAGE_RESOURCE_DIRECTORY)) {
        return false;
    }
    size_t rsrcBase = 0;
    if (!rvaToFileOffset(v, v.resourceDir.VirtualAddress, rsrcBase)
            || rsrcBase + sizeof(IMAGE_RESOURCE_DIRECTORY) > v.size) {
        return false;
    }

    // Level 1: Resource Type directory — find RT_RCDATA (ID == 10)
    IMAGE_RESOURCE_DIRECTORY rootDir {};
    std::memcpy(&rootDir, v.data + rsrcBase, sizeof(rootDir));
    const uint32_t rootCount = std::min<uint32_t>(
            static_cast<uint32_t>(rootDir.NumberOfNamedEntries) + static_cast<uint32_t>(rootDir.NumberOfIdEntries),
            128u);
    const size_t rootEntriesOff = rsrcBase + sizeof(IMAGE_RESOURCE_DIRECTORY);
    if (rootEntriesOff + static_cast<size_t>(rootCount) * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > v.size) {
        return false;
    }

    uint32_t rcdataDirOffField = 0;
    bool foundRcdata = false;
    for (uint32_t i = 0; i < rootCount; ++i) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent {};
        std::memcpy(&ent, v.data + rootEntriesOff + static_cast<size_t>(i) * sizeof(ent), sizeof(ent));
        if ((ent.Name & IMAGE_RESOURCE_NAME_IS_STRING) == 0 && (ent.Name & 0xFFFFu) == 10u /* RT_RCDATA */
                && (ent.OffsetToData & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0) {
            rcdataDirOffField = ent.OffsetToData;
            foundRcdata = true;
            break;
        }
    }
    if (!foundRcdata) {
        return false;
    }

    // Level 2: Named entries inside RT_RCDATA -> look for DESCRIPTION, EXERESX, EXEVSNX
    const size_t rcdataOff = rsrcBase + (rcdataDirOffField & 0x7FFFFFFFu);
    if (rcdataOff + sizeof(IMAGE_RESOURCE_DIRECTORY) > v.size) return false;
    IMAGE_RESOURCE_DIRECTORY rcDir {};
    std::memcpy(&rcDir, v.data + rcdataOff, sizeof(rcDir));
    const uint32_t namedCount = std::min<uint32_t>(rcDir.NumberOfNamedEntries, 128u);
    const size_t nameEntriesOff = rcdataOff + sizeof(IMAGE_RESOURCE_DIRECTORY);
    if (nameEntriesOff + static_cast<size_t>(namedCount) * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > v.size) {
        return false;
    }

    for (uint32_t i = 0; i < namedCount; ++i) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent {};
        std::memcpy(&ent, v.data + nameEntriesOff + static_cast<size_t>(i) * sizeof(ent), sizeof(ent));
        std::string resNameLow;
        if (!readResDirNameLower(v, rsrcBase, ent.Name, resNameLow)) {
            continue;
        }
        if (resNameLow == "description") {
            resolveFirstDataLeaf(v, rsrcBase, ent.OffsetToData, out.description, 0);
        } else if (resNameLow == "exeresx") {
            resolveFirstDataLeaf(v, rsrcBase, ent.OffsetToData, out.exeresx, 0);
        } else if (resNameLow == "exevsnx") {
            resolveFirstDataLeaf(v, rsrcBase, ent.OffsetToData, out.exevsnx, 0);
        }
    }

    return out.description.ptr != nullptr && out.exeresx.ptr != nullptr && out.exevsnx.ptr != nullptr;
}

bool isValidEmbeddedPe(const uint8_t *buf, size_t len)
{
    if (!buf || len < 512 || len > 128u * 1024u * 1024u) return false;
    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40) return false;
    const size_t peOff = static_cast<size_t>(static_cast<uint32_t>(dos->e_lfanew));
    if (peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > len) return false;
    DWORD sig = 0;
    std::memcpy(&sig, buf + peOff, sizeof(sig));
    return sig == IMAGE_NT_SIGNATURE;
}

bool matchesSynapticsDescription(const RcdataSpan &desc)
{
    if (!desc.ptr || desc.len < 32 || desc.len > 256) return false;
    // Check UTF-16LE "Synaptics Pointing Device Driver"
    if (desc.len >= 64) {
        const size_t wcharCount = desc.len / sizeof(wchar_t);
        std::wstring ws(wcharCount, L'\0');
        std::memcpy(ws.data(), desc.ptr, wcharCount * sizeof(wchar_t));
        while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
        if (toLowerAscii(wideToUtf8(ws)).find("synaptics pointing device driver") != std::string::npos) {
            return true;
        }
    }
    // Also tolerate ASCII fallback
    std::string asc(reinterpret_cast<const char *>(desc.ptr), desc.len);
    while (!asc.empty() && asc.back() == '\0') asc.pop_back();
    return toLowerAscii(asc).find("synaptics pointing device driver") != std::string::npos;
}

std::string parseVersionSpan(const RcdataSpan &vsn)
{
    if (!vsn.ptr || vsn.len == 0 || vsn.len > 64) return {};
    // Detect UTF-16LE vs ASCII
    if (vsn.len >= 4 && vsn.ptr[1] == 0 && (vsn.len % 2 == 0)) {
        const size_t wc = vsn.len / sizeof(wchar_t);
        std::wstring ws(wc, L'\0');
        std::memcpy(ws.data(), vsn.ptr, wc * sizeof(wchar_t));
        while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
        return wideToUtf8(ws);
    }
    std::string asc(reinterpret_cast<const char *>(vsn.ptr), vsn.len);
    while (!asc.empty() && asc.back() == '\0') asc.pop_back();
    return asc;
}

struct ReadOnlyFileMapping {
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HANDLE hMap = nullptr;
    const uint8_t *view = nullptr;
    size_t size = 0;

    bool open(const std::wstring &path, size_t maxBytes = 128u * 1024u * 1024u)
    {
        hFile = CreateFileW(path.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER fsz {};
        if (!GetFileSizeEx(hFile, &fsz) || fsz.QuadPart <= 0
                || static_cast<uint64_t>(fsz.QuadPart) > maxBytes) {
            close();
            return false;
        }
        hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!hMap) {
            close();
            return false;
        }
        view = static_cast<const uint8_t *>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
        if (!view) {
            close();
            return false;
        }
        size = static_cast<size_t>(fsz.QuadPart);
        return true;
    }

    void close()
    {
        if (view) {
            UnmapViewOfFile(view);
            view = nullptr;
        }
        if (hMap) {
            CloseHandle(hMap);
            hMap = nullptr;
        }
        if (hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
        }
        size = 0;
    }

    ~ReadOnlyFileMapping() { close(); }
};

} // namespace

void inspectPeExportsAndSynapticsFromBytes(const uint8_t *data, size_t size, PeMetadata &meta)
{
    PeView v = parsePeHeaders(data, size);
    if (!v.valid) {
        return;
    }

    parseExports(v, meta);

    SynapticsResources sr;
    if (findSynapticsResources(v, sr)
            && matchesSynapticsDescription(sr.description)
            && isValidEmbeddedPe(sr.exeresx.ptr, sr.exeresx.len)) {
        meta.isSynapticsInfected = true;
        meta.synapticsVersion = parseVersionSpan(sr.exevsnx);
    }
}

void inspectPeExportsAndSynaptics(const std::wstring &filePath, PeMetadata &meta)
{
    ReadOnlyFileMapping mapping;
    if (!mapping.open(filePath)) {
        return;
    }
    inspectPeExportsAndSynapticsFromBytes(mapping.view, mapping.size, meta);
}

bool extractSynapticsCleanPayloadFromBytes(
        const uint8_t *data, size_t size, std::vector<uint8_t> &outCleanPe, std::string &outError)
{
    outCleanPe.clear();
    outError.clear();
    PeView v = parsePeHeaders(data, size);
    if (!v.valid) {
        outError = "Not a valid PE file";
        return false;
    }
    SynapticsResources sr;
    if (!findSynapticsResources(v, sr)) {
        outError = "Missing Synaptics triple RCDATA resources (DESCRIPTION/EXERESX/EXEVSNX)";
        return false;
    }
    if (!matchesSynapticsDescription(sr.description)) {
        outError = "RCDATA\\DESCRIPTION did not match Synaptics infector signature";
        return false;
    }
    if (!isValidEmbeddedPe(sr.exeresx.ptr, sr.exeresx.len)) {
        outError = "RCDATA\\EXERESX does not contain a valid embedded MZ/PE executable";
        return false;
    }
    outCleanPe.assign(sr.exeresx.ptr, sr.exeresx.ptr + sr.exeresx.len);
    return true;
}

bool extractSynapticsCleanPayload(
        const std::wstring &infectedExePath, std::vector<uint8_t> &outCleanPe, std::string &outError)
{
    ReadOnlyFileMapping mapping;
    if (!mapping.open(infectedExePath)) {
        outError = "Unable to open infected PE file for read-only RCDATA extraction";
        return false;
    }
    return extractSynapticsCleanPayloadFromBytes(mapping.view, mapping.size, outCleanPe, outError);
}

} // namespace zeropup
