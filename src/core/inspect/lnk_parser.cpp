#include "core/inspect/lnk_parser.h"
#include "common/paths.h"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>

namespace zeropup {

namespace {

struct ScopedComInit {
    bool needUninit = false;
    ScopedComInit()
    {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (SUCCEEDED(hr)) {
            needUninit = true;
        }
    }
    ~ScopedComInit()
    {
        if (needUninit) {
            CoUninitialize();
        }
    }
};

} // namespace

LnkInfo inspectShortcut(const std::wstring &lnkPath)
{
    LnkInfo info;
    ScopedComInit com;

    IShellLinkW *psl = nullptr;
    HRESULT hr = CoCreateInstance(
            CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void **>(&psl));
    if (FAILED(hr) || !psl) {
        return info;
    }

    IPersistFile *ppf = nullptr;
    hr = psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void **>(&ppf));
    if (SUCCEEDED(hr) && ppf) {
        hr = ppf->Load(lnkPath.c_str(), STGM_READ);
        if (SUCCEEDED(hr)) {
            wchar_t target[MAX_PATH * 2] = {};
            wchar_t args[2048] = {};
            wchar_t workDir[MAX_PATH * 2] = {};
            WIN32_FIND_DATAW wfd {};

            if (SUCCEEDED(psl->GetPath(target, MAX_PATH * 2, &wfd, SLGP_RAWPATH)) && target[0] != L'\0') {
                info.targetPath = normalizePath(target);
            } else if (SUCCEEDED(psl->GetPath(target, MAX_PATH * 2, &wfd, 0)) && target[0] != L'\0') {
                info.targetPath = normalizePath(target);
            }
            if (SUCCEEDED(psl->GetArguments(args, 2048))) {
                info.arguments = args;
            }
            if (SUCCEEDED(psl->GetWorkingDirectory(workDir, MAX_PATH * 2))) {
                info.workingDir = workDir;
            }
            info.valid = !info.targetPath.empty();
        }
        ppf->Release();
    }
    psl->Release();
    return info;
}

bool setShortcutArguments(const std::wstring &lnkPath, const std::wstring &newArguments)
{
    ScopedComInit com;
    IShellLinkW *psl = nullptr;
    HRESULT hr = CoCreateInstance(
            CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void **>(&psl));
    if (FAILED(hr) || !psl) {
        return false;
    }

    bool ok = false;
    IPersistFile *ppf = nullptr;
    hr = psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void **>(&ppf));
    if (SUCCEEDED(hr) && ppf) {
        // Clear read-only attribute temporarily if set by hijackers
        DWORD attrs = GetFileAttributesW(lnkPath.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesW(lnkPath.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        }
        if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READWRITE))) {
            if (SUCCEEDED(psl->SetArguments(newArguments.c_str()))) {
                ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
            }
        }
        ppf->Release();
    }
    psl->Release();
    return ok;
}

bool createShortcut(
        const std::wstring &lnkPath, const std::wstring &targetPath, const std::wstring &arguments)
{
    ScopedComInit com;
    IShellLinkW *psl = nullptr;
    HRESULT hr = CoCreateInstance(
            CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void **>(&psl));
    if (FAILED(hr) || !psl) {
        return false;
    }
    bool ok = false;
    psl->SetPath(targetPath.c_str());
    psl->SetArguments(arguments.c_str());
    IPersistFile *ppf = nullptr;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void **>(&ppf))) && ppf) {
        ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return ok;
}

} // namespace zeropup
