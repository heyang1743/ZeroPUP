#pragma once

#include "common/minijson.h"
#include "popup/popup_engine.h"

#include <windows.h>

#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace zeropup {

using GuardTerminateAdFn = std::function<bool(DWORD pid, const std::string &ruleId, std::string &outErr)>;
using PopupBlockedCallback = std::function<void(const PopupWindowSnapshot &snap,
                                                const PopupRule &rule,
                                                const std::string &actionTaken,
                                                bool uipiBlockedNeedsGuard)>;

// Lightweight synchronous named-pipe RPC helper to communicate with ZeroPUPGuardSvc
// using only zeropup_common (zero Win8+ imports).
bool callGuardPipePopupRpc(const std::string &method,
                           const minijson::Value &params,
                           minijson::Value &outResult,
                           std::string &outError);

// Capture normalized metadata & geometry for any top-level window (Win7~Win11 native APIs).
bool captureWindowSnapshot(HWND hwnd, PopupWindowSnapshot &outSnap);

// Z-order geometric hit-test penetrating WS_EX_TRANSPARENT / HTTRANSPARENT anti-picker layers
// and skipping DWM-cloaked UWP shell ghosts (dynamically resolves DwmGetWindowAttribute).
HWND findTopWindowAtPoint(POINT screenPt, HWND excludeHwnd = nullptr);

// Gentle-first dismissal ladder: WM_CLOSE -> (220ms verify) -> SC_CLOSE + SW_HIDE;
// on UIPI ERROR_ACCESS_DENIED delegates to ZeroPUPGuardSvc (zero UAC) when available.
std::string dismissWindowGentle(HWND hwnd,
                                const PopupWindowSnapshot &snap,
                                const PopupRule &rule,
                                const GuardTerminateAdFn &guardTerminate,
                                bool &outUipiDeniedWithoutGuard);

// Zero-injection out-of-context WinEventHook monitor running on the caller's Win32 UI thread.
class PopupMonitor
{
public:
    PopupMonitor() = default;
    ~PopupMonitor();

    bool start(PopupEngine *engine,
               GuardTerminateAdFn guardTerminate,
               PopupBlockedCallback onBlocked);
    void stop();

    void setEnabled(bool enabled) { m_enabled = enabled; }
    bool isEnabled() const { return m_enabled; }

    // Must be called periodically (~200ms) from the Win32 timer to perform gentle hide fallback
    // on windows that swallowed WM_CLOSE and to prune cooldown dedupe entries.
    void onTimerTick();

    // Manually inspect an existing HWND (e.g., after adding a new rule or picking a popup).
    bool inspectAndHandleWindow(HWND hwnd);

private:
    static void CALLBACK winEventProc(HWINEVENTHOOK hHook, DWORD event, HWND hwnd,
                                      LONG idObject, LONG idChild, DWORD dwEventThread,
                                      DWORD dwmsEventTime);
    void handleWindowEvent(HWND hwnd);

    struct PendingHideCheck {
        HWND hwnd = nullptr;
        ULONGLONG dueTick = 0;
        bool allowTerminate = false;
        DWORD pid = 0;
        std::string ruleId;
    };

    PopupEngine *m_engine = nullptr;
    GuardTerminateAdFn m_guardTerminate;
    PopupBlockedCallback m_onBlocked;
    HWINEVENTHOOK m_hookShow = nullptr;
    bool m_enabled = true;
    std::unordered_map<HWND, ULONGLONG> m_recentHandled;
    std::vector<PendingHideCheck> m_pendingChecks;
};

} // namespace zeropup
