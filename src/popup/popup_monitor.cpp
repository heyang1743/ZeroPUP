#include "popup/popup_monitor.h"
#include "common/ipc_protocol.h"
#include "common/paths.h"

#include <algorithm>
#include <filesystem>

namespace zeropup {

namespace {

PopupMonitor *g_activeMonitor = nullptr;

bool isWindowDwmCloaked(HWND hwnd)
{
    using DwmGetWindowAttributeFn = HRESULT(WINAPI *)(HWND, DWORD, PVOID, DWORD);
    static DwmGetWindowAttributeFn s_fn = []() -> DwmGetWindowAttributeFn {
        HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
        if (!hDwm) return nullptr;
        return reinterpret_cast<DwmGetWindowAttributeFn>(
                GetProcAddress(hDwm, "DwmGetWindowAttribute"));
    }();
    if (!s_fn) return false;
    constexpr DWORD kDwmwaCloaked = 14;
    DWORD cloaked = 0;
    if (SUCCEEDED(s_fn(hwnd, kDwmwaCloaked, &cloaked, sizeof(cloaked)))) {
        return cloaked != 0;
    }
    return false;
}

std::wstring queryExePathForPid(DWORD pid)
{
    if (pid == 0) return {};
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return {};
    std::wstring buf(1024, L'\0');
    DWORD len = static_cast<DWORD>(buf.size());
    std::wstring out;
    if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len) && len > 0) {
        buf.resize(len);
        out = normalizePath(buf);
    }
    CloseHandle(hProc);
    return out;
}

struct HitTestCtx {
    POINT pt {};
    HWND excludeHwnd = nullptr;
    DWORD selfPid = 0;
    HWND found = nullptr;
};

BOOL CALLBACK enumZOrderHitTestProc(HWND hwnd, LPARAM lParam)
{
    auto *ctx = reinterpret_cast<HitTestCtx *>(lParam);
    if (!hwnd || hwnd == ctx->excludeHwnd) return TRUE;
    if (!IsWindowVisible(hwnd) || IsIconic(hwnd)) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == ctx->selfPid) return TRUE;

    if (isWindowDwmCloaked(hwnd)) return TRUE;

    RECT rc {};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    if (rc.right <= rc.left || rc.bottom <= rc.top) return TRUE;

    if (PtInRect(&rc, ctx->pt)) {
        wchar_t cls[128] = {};
        GetClassNameW(hwnd, cls, 128);
        const std::string clsLow = toLowerAscii(wideToUtf8(cls));
        // Skip transparent desktop wallpaper containers so clicks reach real windows
        if (clsLow == "progman" || clsLow == "workerw") {
            return TRUE;
        }
        ctx->found = hwnd;
        return FALSE; // Stop at the front-most Z-order match!
    }
    return TRUE;
}

} // namespace

bool callGuardPipePopupRpc(const std::string &method,
                           const minijson::Value &params,
                           minijson::Value &outResult,
                           std::string &outError)
{
    HANDLE hPipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) {
        outError = "ZeroPUPGuardSvc pipe unavailable";
        return false;
    }
    auto req = makeRpcRequest(1, method, params);
    bool ok = false;
    if (writePipeFrameOverlapped(hPipe, req.dump(), 2500)) {
        std::string reply;
        if (readPipeFrameOverlapped(hPipe, reply, 2500)) {
            minijson::Value rv;
            if (minijson::parse(reply, rv) && rv.isObject()) {
                if (rv.contains("error")) {
                    outError = rv.get("error").get("message").asString("RPC rejected");
                } else {
                    outResult = rv.get("result");
                    ok = true;
                }
            } else {
                outError = "Malformed RPC reply";
            }
        } else {
            outError = "Timed out reading RPC reply";
        }
    } else {
        outError = "Timed out writing RPC request";
    }
    CloseHandle(hPipe);
    return ok;
}

bool captureWindowSnapshot(HWND hwnd, PopupWindowSnapshot &outSnap)
{
    if (!hwnd || !IsWindow(hwnd)) return false;
    HWND root = GetAncestor(hwnd, GA_ROOT);
    if (root && IsWindow(root)) {
        hwnd = root;
    }
    if (!IsWindowVisible(hwnd)) return false;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return false;

    RECT rc {};
    if (!GetWindowRect(hwnd, &rc)) return false;

    wchar_t clsBuf[256] = {};
    GetClassNameW(hwnd, clsBuf, 256);

    wchar_t titleBuf[512] = {};
    GetWindowTextW(hwnd, titleBuf, 512);

    outSnap = PopupWindowSnapshot{};
    outSnap.hwnd = hwnd;
    outSnap.pid = pid;
    outSnap.exePath = queryExePathForPid(pid);
    if (!outSnap.exePath.empty()) {
        outSnap.processNameLower = toLowerAscii(
                wideToUtf8(std::filesystem::path(outSnap.exePath).filename().wstring()));
    }
    outSnap.className = clsBuf;
    outSnap.title = titleBuf;
    outSnap.style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
    outSnap.exStyle = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
    outSnap.rect = rc;

    HMONITOR hMon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi {};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi)) {
        outSnap.workArea = mi.rcWork;
    } else {
        outSnap.workArea = RECT{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    }

    outSnap.isTopMost = (outSnap.exStyle & WS_EX_TOPMOST) != 0;
    outSnap.isToolWindow = (outSnap.exStyle & WS_EX_TOOLWINDOW) != 0;
    outSnap.isBorderless = ((outSnap.style & WS_CAPTION) != WS_CAPTION)
            || ((outSnap.style & WS_POPUP) != 0);
    outSnap.isOwnedOrPopup = (GetWindow(hwnd, GW_OWNER) != nullptr)
            || ((outSnap.style & WS_POPUP) != 0);

    const int w = outSnap.width();
    const int h = outSnap.height();
    const int distRight = std::abs(outSnap.workArea.right - rc.right);
    const int distBottom = std::abs(outSnap.workArea.bottom - rc.bottom);
    outSnap.isBottomRightCorner = (w > 40 && h > 40 && w <= 760 && h <= 580
            && distRight <= 140 && distBottom <= 140);
    outSnap.capturedAt = currentTimestamp();
    return true;
}

HWND findTopWindowAtPoint(POINT screenPt, HWND excludeHwnd)
{
    HitTestCtx ctx;
    ctx.pt = screenPt;
    ctx.excludeHwnd = excludeHwnd;
    ctx.selfPid = GetCurrentProcessId();
    EnumWindows(enumZOrderHitTestProc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.found;
}

std::string dismissWindowGentle(HWND hwnd,
                                const PopupWindowSnapshot &snap,
                                const PopupRule &rule,
                                const GuardTerminateAdFn &guardTerminate,
                                bool &outUipiDeniedWithoutGuard)
{
    outUipiDeniedWithoutGuard = false;

    if (rule.action == "hide") {
        if (ShowWindowAsync(hwnd, SW_HIDE)) {
            return "SW_HIDE";
        }
    }

    // Dedicated pure-ad termination if explicitly opted-in and safe
    if (rule.action == "terminate" && rule.allowTerminateDedicated
            && !PopupEngine::isMainHostProcessNeverTerminate(snap.processNameLower)) {
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, snap.pid);
        if (hProc) {
            BOOL ok = TerminateProcess(hProc, 0);
            CloseHandle(hProc);
            if (ok) return "Terminated dedicated ad";
        }
        if (guardTerminate) {
            std::string gerr;
            if (guardTerminate(snap.pid, rule.id, gerr)) {
                return "GuardSvc terminated elevated ad";
            }
        }
    }

    // Default gentle ladder step 1: async WM_CLOSE (never hangs, never kills host app)
    SetLastError(0);
    if (PostMessageW(hwnd, WM_CLOSE, 0, 0)) {
        return "WM_CLOSE";
    }
    const DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED) {
        // UIPI blocked our Medium-integrity PostMessage -> delegate zero-UAC to ZeroPUPGuardSvc!
        if (guardTerminate && rule.allowTerminateDedicated
                && !PopupEngine::isMainHostProcessNeverTerminate(snap.processNameLower)) {
            std::string gerr;
            if (guardTerminate(snap.pid, rule.id, gerr)) {
                return "GuardSvc terminated (UIPI bypass)";
            }
        }
        outUipiDeniedWithoutGuard = true;
        return "UIPI_ACCESS_DENIED";
    }

    ShowWindowAsync(hwnd, SW_HIDE);
    return "SW_HIDE";
}

PopupMonitor::~PopupMonitor()
{
    stop();
}

bool PopupMonitor::start(PopupEngine *engine,
                         GuardTerminateAdFn guardTerminate,
                         PopupBlockedCallback onBlocked)
{
    stop();
    m_engine = engine;
    m_guardTerminate = std::move(guardTerminate);
    m_onBlocked = std::move(onBlocked);
    g_activeMonitor = this;

    // Out-of-context WinEventHook: ZERO DLL injection, ~0% idle CPU, Win7~Win11 native!
    m_hookShow = SetWinEventHook(
            EVENT_OBJECT_SHOW,
            EVENT_OBJECT_SHOW,
            nullptr,
            &PopupMonitor::winEventProc,
            0,
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    return m_hookShow != nullptr;
}

void PopupMonitor::stop()
{
    if (m_hookShow) {
        UnhookWinEvent(m_hookShow);
        m_hookShow = nullptr;
    }
    if (g_activeMonitor == this) {
        g_activeMonitor = nullptr;
    }
    m_pendingChecks.clear();
    m_recentHandled.clear();
}

void CALLBACK PopupMonitor::winEventProc(HWINEVENTHOOK, DWORD event, HWND hwnd,
                                         LONG idObject, LONG idChild, DWORD, DWORD)
{
    if (event != EVENT_OBJECT_SHOW || idObject != OBJID_WINDOW || idChild != CHILDID_SELF || !hwnd) {
        return;
    }
    if (g_activeMonitor) {
        g_activeMonitor->handleWindowEvent(hwnd);
    }
}

void PopupMonitor::handleWindowEvent(HWND hwnd)
{
    if (!m_engine) return;
    HWND root = GetAncestor(hwnd, GA_ROOT);
    if (root && IsWindow(root)) {
        hwnd = root;
    }

    PopupWindowSnapshot snap;
    if (!captureWindowSnapshot(hwnd, snap)) {
        return;
    }

    // Passively capture recent floating/corner windows even if currently paused or unmatched,
    // so the user can 1-click block flash-ads that vanish before crosshair picking!
    m_engine->recordRecentFloatingCandidate(snap);

    if (!m_enabled) return;

    const ULONGLONG now = GetTickCount64();
    auto it = m_recentHandled.find(hwnd);
    if (it != m_recentHandled.end() && (now - it->second) < 1500ULL) {
        return;
    }

    auto match = m_engine->evaluate(snap);
    if (!match) return;

    m_recentHandled[hwnd] = now;

    bool uipiDenied = false;
    std::string actionTaken = dismissWindowGentle(
            hwnd, snap, match->rule, m_guardTerminate, uipiDenied);

    if (actionTaken == "WM_CLOSE") {
        PendingHideCheck chk;
        chk.hwnd = hwnd;
        chk.dueTick = now + 220ULL;
        chk.allowTerminate = match->rule.allowTerminateDedicated
                && !PopupEngine::isMainHostProcessNeverTerminate(snap.processNameLower);
        chk.pid = snap.pid;
        chk.ruleId = match->rule.id;
        m_pendingChecks.push_back(std::move(chk));
    }

    m_engine->recordBlocked(snap, match->rule, actionTaken);
    if (m_onBlocked) {
        m_onBlocked(snap, match->rule, actionTaken, uipiDenied);
    }
}

bool PopupMonitor::inspectAndHandleWindow(HWND hwnd)
{
    if (!m_engine || !hwnd || !IsWindow(hwnd)) return false;
    PopupWindowSnapshot snap;
    if (!captureWindowSnapshot(hwnd, snap)) return false;
    auto match = m_engine->evaluate(snap);
    if (!match) return false;
    bool uipiDenied = false;
    std::string action = dismissWindowGentle(hwnd, snap, match->rule, m_guardTerminate, uipiDenied);
    m_engine->recordBlocked(snap, match->rule, action);
    if (m_onBlocked) {
        m_onBlocked(snap, match->rule, action, uipiDenied);
    }
    return true;
}

void PopupMonitor::onTimerTick()
{
    const ULONGLONG now = GetTickCount64();

    // Step 2 of gentle escalation: if a rogue popup swallowed WM_CLOSE, hide it quietly!
    for (auto it = m_pendingChecks.begin(); it != m_pendingChecks.end();) {
        if (now >= it->dueTick) {
            if (IsWindow(it->hwnd) && IsWindowVisible(it->hwnd)) {
                PostMessageW(it->hwnd, WM_SYSCOMMAND, SC_CLOSE, 0);
                ShowWindowAsync(it->hwnd, SW_HIDE);
            }
            it = m_pendingChecks.erase(it);
        } else {
            ++it;
        }
    }

    // Prune stale HWND dedupe entries
    for (auto it = m_recentHandled.begin(); it != m_recentHandled.end();) {
        if ((now - it->second) > 10000ULL || !IsWindow(it->first)) {
            it = m_recentHandled.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace zeropup
