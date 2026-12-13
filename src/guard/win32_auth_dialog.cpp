#include "guard/win32_auth_dialog.h"
#include "common/paths.h"
#include "core/security/tamper_auth.h"

#include <windows.h>

#include <algorithm>
#include <cstring>

namespace zeropup {

bool rgbaToTopDownBgra(
        const std::vector<uint8_t> &rgba, int width, int height, std::vector<uint8_t> &outBgra)
{
    outBgra.clear();
    if (width <= 0 || height <= 0 || width > 1024 || height > 1024) {
        return false;
    }
    const size_t expected = static_cast<size_t>(width) * static_cast<size_t>(height) * 4ULL;
    if (rgba.size() != expected) {
        return false;
    }
    outBgra.resize(expected);
    for (size_t i = 0; i < expected; i += 4) {
        outBgra[i + 0] = rgba[i + 2]; // B
        outBgra[i + 1] = rgba[i + 1]; // G
        outBgra[i + 2] = rgba[i + 0]; // R
        outBgra[i + 3] = rgba[i + 3]; // A
    }
    return true;
}

namespace {

constexpr int kCtrlRefresh = 1001;
constexpr int kCtrlCodeEdit = 1002;
constexpr int kCtrlPinLabel = 1003;
constexpr int kCtrlPinEdit = 1004;
constexpr int kCtrlStatus = 1005;
constexpr int kCtrlOk = 1006;
constexpr int kCtrlCancel = 1007;

struct DialogState {
    std::string actionScope;
    std::wstring promptText;
    PipeCallFn pipeCall;

    std::string challengeId;
    int imgWidth = 0;
    int imgHeight = 0;
    std::vector<uint8_t> bgraPixels;
    bool pinRequired = false;

    std::wstring statusText;
    bool verifiedOk = false;
    std::string verifiedTicket;
    std::string lastError;

    HWND hWnd = nullptr;
    HWND hCodeEdit = nullptr;
    HWND hPinLabel = nullptr;
    HWND hPinEdit = nullptr;
    HWND hStatus = nullptr;
    HFONT hFont = nullptr;
    HFONT hBoldFont = nullptr;
    RECT imgRect { 20, 62, 340, 155 };
};

void setStatus(DialogState *st, const std::wstring &msg)
{
    st->statusText = msg;
    if (st->hStatus) {
        SetWindowTextW(st->hStatus, msg.c_str());
    }
}

void fetchFreshChallenge(DialogState *st)
{
    st->challengeId.clear();
    st->bgraPixels.clear();
    st->imgWidth = 0;
    st->imgHeight = 0;

    minijson::Value params = minijson::Value::object();
    params.set("action", st->actionScope);
    minijson::Value res;
    std::string err;
    if (!st->pipeCall("security.requestChallenge", params, res, err)) {
        st->lastError = err;
        setStatus(st, L"无法获取服务端验证码: " + utf8ToWide(err));
        InvalidateRect(st->hWnd, &st->imgRect, TRUE);
        return;
    }

    if (res.get("blocked_by_lockout").asBool(false)) {
        int sec = res.get("lockout_remaining_sec").asInt(30);
        st->lastError = "Locked out due to repeated failed attempts";
        setStatus(st, L"错误次数过多，已安全锁定 " + std::to_wstring(sec) + L" 秒，请稍后重试。");
        InvalidateRect(st->hWnd, &st->imgRect, TRUE);
        return;
    }

    st->challengeId = res.get("challenge_id").asString();
    st->imgWidth = res.get("width").asInt(TamperAuth::kChallengeWidth);
    st->imgHeight = res.get("height").asInt(TamperAuth::kChallengeHeight);
    st->pinRequired = res.get("pin_required").asBool(false);

    std::vector<uint8_t> rgba;
    const std::string b64 = res.get("rgba_base64").asString();
    if (!TamperAuth::base64Decode(b64, rgba)
            || !rgbaToTopDownBgra(rgba, st->imgWidth, st->imgHeight, st->bgraPixels)) {
        st->lastError = "Failed to decode server challenge bitmap";
        setStatus(st, L"验证码位图解码失败，请点击刷新重试。");
    } else {
        setStatus(st, st->pinRequired
                        ? L"请输入上方 6 位图形验证码与维护 PIN 密码。"
                        : L"请输入上方 6 位图形验证码以授权操作（60 秒有效）。");
    }

    if (st->hPinLabel && st->hPinEdit) {
        const int cmd = st->pinRequired ? SW_SHOW : SW_HIDE;
        ShowWindow(st->hPinLabel, cmd);
        ShowWindow(st->hPinEdit, cmd);
    }
    if (st->hCodeEdit) {
        SetWindowTextW(st->hCodeEdit, L"");
        SetFocus(st->hCodeEdit);
    }
    InvalidateRect(st->hWnd, &st->imgRect, TRUE);
}

void submitChallenge(DialogState *st)
{
    if (st->challengeId.empty()) {
        fetchFreshChallenge(st);
        return;
    }

    wchar_t codeBuf[32] = {};
    wchar_t pinBuf[128] = {};
    if (st->hCodeEdit) GetWindowTextW(st->hCodeEdit, codeBuf, 32);
    if (st->hPinEdit) GetWindowTextW(st->hPinEdit, pinBuf, 128);

    std::string code = wideToUtf8(codeBuf);
    std::string pin = wideToUtf8(pinBuf);
    if (code.size() != 6) {
        setStatus(st, L"请输入完整的 6 位数字验证码。");
        if (st->hCodeEdit) SetFocus(st->hCodeEdit);
        return;
    }

    minijson::Value params = minijson::Value::object();
    params.set("challenge_id", st->challengeId);
    params.set("code", code);
    params.set("pin", pin);
    params.set("action", st->actionScope);

    minijson::Value res;
    std::string err;
    if (!st->pipeCall("security.verifyChallenge", params, res, err)) {
        st->lastError = err;
        setStatus(st, L"验证请求失败: " + utf8ToWide(err));
        return;
    }

    if (res.get("ok").asBool(false)) {
        st->verifiedTicket = res.get("ticket").asString();
        st->verifiedOk = !st->verifiedTicket.empty();
        if (st->verifiedOk) {
            DestroyWindow(st->hWnd);
            return;
        }
    }

    const int lockSec = res.get("lockout_remaining_sec").asInt(0);
    const std::string srvErr = res.get("error").asString("Verification failed");
    st->lastError = srvErr;
    if (lockSec > 0) {
        setStatus(st, L"验证失败次数过多，已安全锁定 " + std::to_wstring(lockSec) + L" 秒。");
    } else {
        setStatus(st, L"验证失败: " + utf8ToWide(srvErr) + L"（已自动刷新验证码）");
        fetchFreshChallenge(st);
    }
}

LRESULT CALLBACK authDlgWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));

    switch (msg) {
    case WM_NCCREATE: {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return TRUE;
    }
    case WM_CREATE: {
        if (!st) return -1;
        st->hWnd = hWnd;
        st->hFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei");
        st->hBoldFont = CreateFontW(-15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei");

        HWND hPrompt = CreateWindowExW(0, L"STATIC", st->promptText.c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT, 20, 14, 420, 42, hWnd, nullptr, nullptr, nullptr);
        SendMessageW(hPrompt, WM_SETFONT, reinterpret_cast<WPARAM>(st->hBoldFont), TRUE);

        HWND hRefresh = CreateWindowExW(0, L"BUTTON", L"刷新验证码",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 352, 92, 88, 32, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlRefresh)), nullptr, nullptr);
        SendMessageW(hRefresh, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        HWND hCodeLbl = CreateWindowExW(0, L"STATIC", L"6 位验证码:",
                WS_CHILD | WS_VISIBLE | SS_LEFT, 20, 174, 96, 24, hWnd, nullptr, nullptr, nullptr);
        SendMessageW(hCodeLbl, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        st->hCodeEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_AUTOHSCROLL,
                122, 170, 180, 28, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlCodeEdit)), nullptr, nullptr);
        SendMessageW(st->hCodeEdit, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);
        SendMessageW(st->hCodeEdit, EM_SETLIMITTEXT, 6, 0);

        st->hPinLabel = CreateWindowExW(0, L"STATIC", L"维护 PIN:",
                WS_CHILD | SS_LEFT, 20, 212, 96, 24, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlPinLabel)), nullptr, nullptr);
        SendMessageW(st->hPinLabel, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        st->hPinEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                122, 208, 180, 28, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlPinEdit)), nullptr, nullptr);
        SendMessageW(st->hPinEdit, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);
        SendMessageW(st->hPinEdit, EM_SETLIMITTEXT, 32, 0);

        st->hStatus = CreateWindowExW(0, L"STATIC", L"正在连接 ZeroPUPGuardSvc 获取验证码...",
                WS_CHILD | WS_VISIBLE | SS_LEFT, 20, 246, 420, 36, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlStatus)), nullptr, nullptr);
        SendMessageW(st->hStatus, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        HWND hOk = CreateWindowExW(0, L"BUTTON", L"确认授权",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 244, 290, 96, 32, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlOk)), nullptr, nullptr);
        SendMessageW(hOk, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        HWND hCancel = CreateWindowExW(0, L"BUTTON", L"取消",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 348, 290, 92, 32, hWnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlCancel)), nullptr, nullptr);
        SendMessageW(hCancel, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);

        fetchFreshChallenge(st);
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps {};
        HDC hdc = BeginPaint(hWnd, &ps);
        if (st) {
            // Draw border box around captcha area
            HBRUSH bgBrush = CreateSolidBrush(RGB(24, 28, 36));
            FillRect(hdc, &st->imgRect, bgBrush);
            DeleteObject(bgBrush);
            FrameRect(hdc, &st->imgRect, static_cast<HBRUSH>(GetStockObject(GRAY_BRUSH)));

            if (!st->bgraPixels.empty() && st->imgWidth > 0 && st->imgHeight > 0) {
                BITMAPINFO bmi {};
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = st->imgWidth;
                bmi.bmiHeader.biHeight = -st->imgHeight; // top-down DIB
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;

                SetStretchBltMode(hdc, HALFTONE);
                StretchDIBits(hdc,
                        st->imgRect.left + 2, st->imgRect.top + 2,
                        (st->imgRect.right - st->imgRect.left) - 4,
                        (st->imgRect.bottom - st->imgRect.top) - 4,
                        0, 0, st->imgWidth, st->imgHeight,
                        st->bgraPixels.data(), &bmi, DIB_RGB_COLORS, SRCCOPY);
            }
        }
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_COMMAND: {
        if (!st) break;
        const int id = LOWORD(wParam);
        if (id == kCtrlRefresh) {
            fetchFreshChallenge(st);
            return 0;
        }
        if (id == kCtrlOk || id == IDOK) {
            submitChallenge(st);
            return 0;
        }
        if (id == kCtrlCancel || id == IDCANCEL) {
            st->lastError = "Cancelled by user";
            DestroyWindow(hWnd);
            return 0;
        }
        break;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdcStatic = reinterpret_cast<HDC>(wParam);
        SetBkMode(hdcStatic, TRANSPARENT);
        return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_BTNFACE));
    }
    case WM_CLOSE:
        if (st && !st->verifiedOk && st->lastError.empty()) {
            st->lastError = "Cancelled by user";
        }
        DestroyWindow(hWnd);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->hFont) { DeleteObject(st->hFont); st->hFont = nullptr; }
            if (st->hBoldFont) { DeleteObject(st->hBoldFont); st->hBoldFont = nullptr; }
        }
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

} // namespace

bool runWin32ChallengeDialog(
        const std::string &actionScope,
        const std::wstring &dialogTitle,
        const std::wstring &promptText,
        const PipeCallFn &pipeCall,
        std::string &outTicket,
        std::string &outError)
{
    outTicket.clear();
    outError.clear();

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    static constexpr const wchar_t *kClassName = L"ZeroPUPWin32AuthChallengeWnd";

    WNDCLASSEXW wc {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = authDlgWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    DialogState state;
    state.actionScope = actionScope;
    state.promptText = promptText;
    state.pipeCall = pipeCall;

    const int winW = 472;
    const int winH = 372;
    const int screenW = GetSystemMetrics(SM_CXSCREEN);
    const int screenH = GetSystemMetrics(SM_CYSCREEN);
    const int x = std::max(0, (screenW - winW) / 2);
    const int y = std::max(0, (screenH - winH) / 2);

    HWND hWnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            kClassName,
            dialogTitle.c_str(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x, y, winW, winH,
            nullptr, nullptr, hInst, &state);
    if (!hWnd) {
        outError = "Failed to create Win32 verification dialog (no interactive desktop session?)";
        return false;
    }

    ShowWindow(hWnd, SW_SHOW);
    SetForegroundWindow(hWnd);

    MSG msg {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            SendMessageW(hWnd, WM_COMMAND, kCtrlOk, 0);
            continue;
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            SendMessageW(hWnd, WM_COMMAND, kCtrlCancel, 0);
            continue;
        }
        if (!IsDialogMessageW(hWnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (state.verifiedOk) {
        outTicket = state.verifiedTicket;
        return true;
    }
    outError = state.lastError.empty() ? "Verification failed or cancelled" : state.lastError;
    return false;
}

} // namespace zeropup
