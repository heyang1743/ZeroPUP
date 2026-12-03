#include "core/inspect/codesign.h"
#include "common/paths.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <cstdio>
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

std::string extractSignerFromCryptMsg(HCRYPTMSG hMsg, HCERTSTORE hStore, std::string &outThumb)
{
    if (!hMsg || !hStore) return {};
    DWORD signerInfoSize = 0;
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) || signerInfoSize == 0) {
        return {};
    }
    std::vector<BYTE> buf(signerInfoSize);
    auto *signerInfo = reinterpret_cast<CMSG_SIGNER_INFO *>(buf.data());
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, signerInfo, &signerInfoSize)) {
        return {};
    }
    CERT_INFO ci {};
    ci.Issuer = signerInfo->Issuer;
    ci.SerialNumber = signerInfo->SerialNumber;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(
            hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
    if (!cert) {
        return {};
    }
    outThumb = certThumbprint(cert);
    wchar_t nameBuf[512] = {};
    DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 512);
    CertFreeCertificateContext(cert);
    if (n > 1) {
        return wideToUtf8(std::wstring(nameBuf));
    }
    return {};
}

bool extractEmbeddedSigner(const std::wstring &filePath, std::string &outSigner, std::string &outThumb)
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
    outSigner = extractSignerFromCryptMsg(hMsg, hStore, outThumb);
    if (hMsg) CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    return !outSigner.empty();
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
    LONG status = WinVerifyTrust(nullptr, &policy, &wtd);

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &wtd);
    return status;
}

bool verifyCatalogOffline(const std::wstring &filePath, SignatureInfo &info)
{
    HCATADMIN hCatAdmin = nullptr;
    if (!CryptCATAdminAcquireContext2(&hCatAdmin, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
        if (!CryptCATAdminAcquireContext(&hCatAdmin, nullptr, 0)) {
            return false;
        }
    }

    // Note: keep hFile open during WinVerifyTrust so WINTRUST_CATALOG_INFO can pass hMemberFile
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashSize, nullptr, 0);
    if (hashSize == 0) {
        CloseHandle(hFile);
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }
    std::vector<BYTE> hash(hashSize);
    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashSize, hash.data(), 0)) {
        CloseHandle(hFile);
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), hashSize, 0, nullptr);
    if (!hCatInfo) {
        CloseHandle(hFile);
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    CATALOG_INFO catInfo {};
    catInfo.cbStruct = sizeof(catInfo);
    bool valid = false;
    if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
        std::wstring memberTag;
        memberTag.reserve(hashSize * 2);
        static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
        for (DWORD i = 0; i < hashSize; ++i) {
            memberTag.push_back(kHex[(hash[i] >> 4) & 0x0F]);
            memberTag.push_back(kHex[hash[i] & 0x0F]);
        }

        WINTRUST_CATALOG_INFO wtci {};
        wtci.cbStruct = sizeof(wtci);
        wtci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
        wtci.pcwszMemberFilePath = filePath.c_str();
        wtci.pcwszMemberTag = memberTag.c_str();
        wtci.hMemberFile = hFile;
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
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
                | WTD_LIFETIME_SIGNING_FLAG;

        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG st = WinVerifyTrust(nullptr, &policy, &wtd);
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &wtd);

        info.isSigned = true;
        info.isCatalogSigned = true;
        extractEmbeddedSigner(catInfo.wszCatalogFile, info.signerName, info.thumbprint);
        if (st == ERROR_SUCCESS) {
            info.isValid = true;
            info.statusText = "Valid (Catalog)";
            valid = true;
        } else {
            char hexBuf[32];
            std::snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(st));
            info.isValid = false;
            info.statusText = std::string("Invalid (Catalog ") + hexBuf + ")";
        }
    }

    CloseHandle(hFile);
    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
    CryptCATAdminReleaseContext(hCatAdmin, 0);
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
        extractEmbeddedSigner(filePath, info.signerName, info.thumbprint);
        info.statusText = "Valid";
        return info;
    }

    if (embeddedStatus == TRUST_E_NOSIGNATURE || embeddedStatus == TRUST_E_SUBJECT_FORM_UNKNOWN) {
        // Fallback to Windows system catalog verification (covers most inbox OS binaries)
        if (verifyCatalogOffline(filePath, info)) {
            return info;
        }
        info.isSigned = false;
        info.isValid = false;
        info.statusText = "Unsigned";
        return info;
    }

    // Embedded signature exists but failed chain/trust check — still extract signer for PUP blacklist matching!
    info.isSigned = true;
    info.isValid = false;
    extractEmbeddedSigner(filePath, info.signerName, info.thumbprint);
    info.statusText = "Untrusted/Invalid";
    return info;
}

} // namespace zeropup
