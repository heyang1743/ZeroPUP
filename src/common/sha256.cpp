#include "common/sha256.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstdio>
#include <vector>

namespace zeropup {

namespace {

std::string bytesToHex(const uint8_t *bytes, size_t len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    return out;
}

struct BcryptHashContext
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> hashObj;
    DWORD hashLen = 0;

    bool init()
    {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
            return false;
        }
        DWORD objLen = 0;
        DWORD cb = 0;
        if (!BCRYPT_SUCCESS(BCryptGetProperty(
                    alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0))) {
            return false;
        }
        if (!BCRYPT_SUCCESS(BCryptGetProperty(
                    alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cb, 0))) {
            return false;
        }
        hashObj.resize(objLen);
        if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, hashObj.data(), objLen, nullptr, 0, 0))) {
            return false;
        }
        return true;
    }

    bool update(const uint8_t *data, size_t len)
    {
        if (len == 0) {
            return true;
        }
        return BCRYPT_SUCCESS(BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0));
    }

    std::string finish()
    {
        std::vector<uint8_t> digest(hashLen);
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest.data(), hashLen, 0))) {
            return {};
        }
        return bytesToHex(digest.data(), digest.size());
    }

    ~BcryptHashContext()
    {
        if (hash) {
            BCryptDestroyHash(hash);
        }
        if (alg) {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }
};

} // namespace

std::string sha256Bytes(const uint8_t *data, size_t size)
{
    BcryptHashContext ctx;
    if (!ctx.init()) {
        return {};
    }
    if (!ctx.update(data, size)) {
        return {};
    }
    return ctx.finish();
}

std::string sha256String(const std::string &text)
{
    return sha256Bytes(reinterpret_cast<const uint8_t *>(text.data()), text.size());
}

std::string sha256File(const std::wstring &filePath)
{
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return {};
    }

    BcryptHashContext ctx;
    if (!ctx.init()) {
        CloseHandle(hFile);
        return {};
    }

    std::vector<uint8_t> buf(64 * 1024);
    DWORD bytesRead = 0;
    bool ok = true;
    while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr)) {
        if (bytesRead == 0) {
            break;
        }
        if (!ctx.update(buf.data(), bytesRead)) {
            ok = false;
            break;
        }
    }
    CloseHandle(hFile);
    return ok ? ctx.finish() : std::string {};
}

} // namespace zeropup
