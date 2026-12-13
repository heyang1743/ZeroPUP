#include "common/hardening.h"
#include "popup/popup_window.h"

#include <windows.h>

#include <cstring>

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR lpCmdLine, int)
{
    zeropup::applyProcessHardening();

    const bool startMinimized = (lpCmdLine != nullptr)
            && (wcsstr(lpCmdLine, L"--minimized") != nullptr);

    // Single-instance guard: if already running, bring the existing window to foreground
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\ZeroPUPPopupBlockerSingleInstanceMutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        if (!startMinimized) {
            HWND hExisting = FindWindowW(zeropup::kPopupBlockerWndClass, nullptr);
            if (hExisting) {
                PostMessageW(hExisting, zeropup::kMsgShowPopupBlocker, 0, 0);
            }
        }
        CloseHandle(hMutex);
        return 0;
    }

    int rc = zeropup::runPopupBlockerApp(hInstance, startMinimized);
    if (hMutex) {
        CloseHandle(hMutex);
    }
    return rc;
}
