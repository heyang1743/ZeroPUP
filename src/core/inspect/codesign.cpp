#include "core/inspect/codesign.h"
#include "common/paths.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <cstdio>
#include <cstring>
#include <vector>

namespace zeropup {

namespace {

std::string certThumbprint(PCCERT_CONTEXT ctx)
{
    if (!ctx) return {};
    BYTE hash[20] = {};
    DWORD len = sizeof(hash);
    if (!CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash, &len)) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (DWORD i = 0; i < len; ++i) {
        out[i * 2] = kHex[(hash[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[hash[i] & 0x0F];
    }
    return out;
}

#ifndef szOID_NESTED_SIGNATURE
#define szOID_NESTED_SIGNATURE "1.3.6.1.4.1.311.2.4.1"
#endif

void addUniqueSigner(std::vector<std::string> &allSigners, const std::string &name)
{
    if (name.empty()) return;
    std::string low = toLowerAscii(name);
    for (const auto &existing : allSigners) {
        if (toLowerAscii(existing) == low) {
            return;
        }
    }
    allSigners.push_back(name);
}

void collectSignersFromCryptMsg(HCRYPTMSG hMsg, HCERTSTORE hStore, std::string &outPrimarySigner,
        std::string &outPrimaryThumb, std::vector<std::string> &outAllSigners, int depth)
{
    if (!hMsg || !hStore || depth > 4) return;

    DWORD signerCount = 0;
    DWORD countSize = sizeof(signerCount);
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_COUNT_PARAM, 0, &signerCount, &countSize) || signerCount == 0) {
        signerCount = 1;
    }

    for (DWORD idx = 0; idx < signerCount; ++idx) {
        DWORD signerInfoSize = 0;
        if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, idx, nullptr, &signerInfoSize) || signerInfoSize == 0) {
            continue;
        }
        std::vector<BYTE> buf(signerInfoSize);
        auto *signerInfo = reinterpret_cast<CMSG_SIGNER_INFO *>(buf.data());
        if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, idx, signerInfo, &signerInfoSize)) {
            continue;
        }

        CERT_INFO ci {};
        ci.Issuer = signerInfo->Issuer;
        ci.SerialNumber = signerInfo->SerialNumber;
        PCCERT_CONTEXT cert = CertFindCertificateInStore(
                hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
        if (cert) {
            std::string thumb = certThumbprint(cert);
            wchar_t nameBuf[512] = {};
            DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 512);
            CertFreeCertificateContext(cert);
            if (n > 1) {
                std::string name = wideToUtf8(std::wstring(nameBuf));
                if (outPrimarySigner.empty()) {
                    outPrimarySigner = name;
                    outPrimaryThumb = thumb;
                }
                addUniqueSigner(outAllSigners, name);
            }
        }

        // Recursively inspect nested Authenticode signatures (e.g. dual SHA-1/SHA-2 or WHQL nested cert)
        for (DWORD a = 0; a < signerInfo->UnauthAttrs.cAttr; ++a) {
            const CRYPT_ATTRIBUTE &attr = signerInfo->UnauthAttrs.rgAttr[a];
            if (!attr.pszObjId || std::strcmp(attr.pszObjId, szOID_NESTED_SIGNATURE) != 0) {
                continue;
            }
            for (DWORD v = 0; v < attr.cValue; ++v) {
                CERT_BLOB blob {};
                blob.cbData = attr.rgValue[v].cbData;
                blob.pbData = attr.rgValue[v].pbData;
                if (!blob.pbData || blob.cbData == 0) continue;

                HCERTSTORE hNestedStore = nullptr;
                HCRYPTMSG hNestedMsg = nullptr;
                if (CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob,
                            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                            nullptr, nullptr, nullptr, &hNestedStore, &hNestedMsg, nullptr)) {
                    collectSignersFromCryptMsg(hNestedMsg, hNestedStore, outPrimarySigner,
                            outPrimaryThumb, outAllSigners, depth + 1);
                    if (hNestedMsg) CryptMsgClose(hNestedMsg);
                    if (hNestedStore) CertCloseStore(hNestedStore, 0);
                }
            }
        }
    }
}

void finalizeSignerFlags(SignatureInfo &info)
{
    if (!info.signerName.empty()) {
        addUniqueSigner(info.allSignerNames, info.signerName);
    }
    for (const auto &s : info.allSignerNames) {
        std::string low = toLowerAscii(s);
        if (low.find("microsoft windows hardware compatibility publisher") != std::string::npos) {
            info.isWhqlThirdParty = true;
            break;
        }
    }
}

bool extractEmbeddedSigner(const std::wstring &filePath, SignatureInfo &info)
{
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, filePath.c_str(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType, &formatType, &hStore, &hMsg, nullptr);
    if (!ok) {
        return false;
    }
    collectSignersFromCryptMsg(hMsg, hStore, info.signerName, info.thumbprint, info.allSignerNames, 0);
    if (hMsg) CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    finalizeSignerFlags(info);
    return !info.signerName.empty();
}

LONG verifyEmbeddedOffline(const std::wstring &filePath)
{
    WINTRUST_FILE_INFO fileInfo {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA wtd {};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);
    return status;
}

using CryptCATAdminAcquireContext2Fn = BOOL(WINAPI *)(
        HCATADMIN *, const GUID *, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
using CryptCATAdminCalcHashFromFileHandle2Fn = BOOL(WINAPI *)(
        HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);

bool verifyCatalogWithAlg(const std::wstring &filePath, HANDLE hFile, const wchar_t *alg,
        bool allowLegacyFallback, SignatureInfo &info)
{
    GUID driverAction = DRIVER_ACTION_VERIFY;
    HCATADMIN hCatAdmin = nullptr;

    HMODULE hWintrust = GetModuleHandleW(L"wintrust.dll");
    auto fnAcquire2 = hWintrust
            ? reinterpret_cast<CryptCATAdminAcquireContext2Fn>(
                      GetProcAddress(hWintrust, "CryptCATAdminAcquireContext2"))
            : nullptr;
    auto fnCalcHash2 = hWintrust
            ? reinterpret_cast<CryptCATAdminCalcHashFromFileHandle2Fn>(
                      GetProcAddress(hWintrust, "CryptCATAdminCalcHashFromFileHandle2"))
            : nullptr;

    const bool useV2 = (fnAcquire2 != nullptr && fnCalcHash2 != nullptr && alg != nullptr);
    if (useV2) {
        if (!fnAcquire2(&hCatAdmin, &driverAction, alg, nullptr, 0)) {
            return false;
        }
    } else {
        if (!allowLegacyFallback) {
            return false;
        }
        if (!CryptCATAdminAcquireContext(&hCatAdmin, &driverAction, 0)) {
            return false;
        }
    }

    DWORD hashSize = 0;
    if (useV2) {
        fnCalcHash2(hCatAdmin, hFile, &hashSize, nullptr, 0);
    } else {
        CryptCATAdminCalcHashFromFileHandle(hFile, &hashSize, nullptr, 0);
    }
    if (hashSize == 0) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    std::vector<BYTE> hash(hashSize);
    const BOOL calcOk = useV2
            ? fnCalcHash2(hCatAdmin, hFile, &hashSize, hash.data(), 0)
            : CryptCATAdminCalcHashFromFileHandle(hFile, &hashSize, hash.data(), 0);
    if (!calcOk) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    std::wstring memberTag;
    memberTag.reserve(hashSize * 2);
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    for (DWORD i = 0; i < hashSize; ++i) {
        memberTag.push_back(kHex[(hash[i] >> 4) & 0x0F]);
        memberTag.push_back(kHex[hash[i] & 0x0F]);
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(
            hCatAdmin, hash.data(), hashSize, 0, nullptr);

    bool valid = false;
    LONG lastErr = 0;
    while (hCatInfo && !valid) {
        CATALOG_INFO catInfo {};
        catInfo.cbStruct = sizeof(catInfo);
        if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
            WINTRUST_CATALOG_INFO wtci {};
            wtci.cbStruct = sizeof(wtci);
            wtci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
            wtci.pcwszMemberFilePath = filePath.c_str();
            wtci.pcwszMemberTag = memberTag.c_str();
            wtci.pbCalculatedFileHash = hash.data();
            wtci.cbCalculatedFileHash = hashSize;
            wtci.hCatAdmin = hCatAdmin;

            WINTRUST_DATA wtd {};
            wtd.cbStruct = sizeof(wtd);
            wtd.dwUIChoice = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wtd.pCatalog = &wtci;
            wtd.dwStateAction = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG st = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);

            info.isSigned = true;
            info.isCatalogSigned = true;
            lastErr = st;
            if (st == ERROR_SUCCESS) {
                info.isValid = true;
                info.statusText = "Valid (Catalog)";
                extractEmbeddedSigner(catInfo.wszCatalogFile, info);
                valid = true;
                break;
            }
            if (info.signerName.empty()) {
                extractEmbeddedSigner(catInfo.wszCatalogFile, info);
            }
        }

        HCATINFO prev = hCatInfo;
        hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), hashSize, 0, &prev);
    }

    if (!valid && info.isCatalogSigned) {
        char hexBuf[32];
        std::snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(lastErr));
        info.statusText = std::string("Invalid (Catalog ") + hexBuf + ")";
    }

    if (hCatInfo) {
        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
    }
    CryptCATAdminReleaseContext(hCatAdmin, 0);
    return valid;
}

bool verifyCatalogOffline(const std::wstring &filePath, SignatureInfo &info)
{
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool valid = verifyCatalogWithAlg(filePath, hFile, BCRYPT_SHA256_ALGORITHM, true, info);
    if (!valid) {
        valid = verifyCatalogWithAlg(filePath, hFile, BCRYPT_SHA1_ALGORITHM, false, info);
    }
    CloseHandle(hFile);
    return valid;
}

} // namespace

SignatureInfo inspectCodeSignature(const std::wstring &filePath)
{
    SignatureInfo info;
    if (filePath.empty()) {
        info.statusText = "NoFile";
        return info;
    }

    const LONG embeddedStatus = verifyEmbeddedOffline(filePath);
    if (embeddedStatus == ERROR_SUCCESS) {
        info.isSigned = true;
        info.isValid = true;
        extractEmbeddedSigner(filePath, info);
        info.statusText = "Valid";
        return info;
    }

    if (embeddedStatus == TRUST_E_NOSIGNATURE || embeddedStatus == TRUST_E_SUBJECT_FORM_UNKNOWN) {
        // Fallback to Windows system catalog verification (SHA-256 -> SHA-1 across all matching catalogs)
        if (verifyCatalogOffline(filePath, info)) {
            return info;
        }
        if (!info.isCatalogSigned) {
            info.isSigned = false;
            info.isValid = false;
            info.statusText = "Unsigned";
        }
        return info;
    }

    // Embedded signature exists but failed chain/trust check — still extract signer for PUP blacklist matching.
    // Precisely flag TRUST_E_BAD_DIGEST (copied/repackaged certificate or tampered PE body) vs expired/untrusted certs.
    info.isSigned = true;
    info.isValid = false;
    info.hasBadDigest = (embeddedStatus == TRUST_E_BAD_DIGEST);
    extractEmbeddedSigner(filePath, info);
    info.statusText = info.hasBadDigest ? "Corrupt/Tampered Digest (TRUST_E_BAD_DIGEST)" : "Untrusted/Invalid";
    return info;
}

} // namespace zeropup
