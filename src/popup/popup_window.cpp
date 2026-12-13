#include "popup/popup_window.h"
#include "common/paths.h"
#include "popup/toast_auditor.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace zeropup {

namespace {

constexpr UINT kMsgTray = WM_APP + 10;
constexpr UINT kTimerMonitor = 1;
constexpr UINT kTimerPicker = 2;
constexpr UINT kTimerHealth = 3;
constexpr int kHotkeyInstantPick = 9001;

// Main window control IDs
constexpr int kIdBtnToggle = 1001;
constexpr int kIdBtnPick = 1002;
constexpr int kIdBtnAddRule = 1003;
constexpr int kIdBtnToast = 1004;
constexpr int kIdChkAutoStart = 1005;
constexpr int kIdTabMain = 1010;
constexpr int kIdListHistory = 1020;
constexpr int kIdListRules = 1021;
constexpr int kIdListRecent = 1022;

// Action bar button IDs (context-sensitive per active tab)
constexpr int kIdAct1 = 1031;
constexpr int kIdAct2 = 1032;
constexpr int kIdAct3 = 1033;
constexpr int kIdAct4 = 1034;

// Tray menu IDs
constexpr int kTrayOpen = 2001;
constexpr int kTrayPick = 2002;
constexpr int kTrayAddRule = 2003;
constexpr int kTrayToggle = 2004;
constexpr int kTrayExit = 2005;

constexpr wchar_t kAutoStartRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kAutoStartValueName[] = L"ZeroPUPPopupBlocker";

std::wstring getLocalAppDataZeroPupDir()
{
    PWSTR p = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p)) && p) {
        base = p;
        CoTaskMemFree(p);
    }
    if (base.empty()) {
        wchar_t buf[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH) > 0) base = buf;
    }
    if (base.empty()) base = getExecutableDir();
    std::filesystem::path dir = std::filesystem::path(base) / L"ZeroPUP";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir.wstring();
}

std::wstring getRoamingAppDataZeroPupDir()
{
    PWSTR p = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &p)) && p) {
        base = p;
        CoTaskMemFree(p);
    }
    if (base.empty()) {
        wchar_t buf[MAX_PATH] = {};
        if (GetEnvironmentVariableW(L"APPDATA", buf, MAX_PATH) > 0) base = buf;
    }
    if (base.empty()) return {};
    std::filesystem::path dir = std::filesystem::path(base) / L"ZeroPUP";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir.wstring();
}

bool isAutoStartEnabled()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kAutoStartRunKey, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS
            || !hKey) {
        return false;
    }
    DWORD type = 0, cb = 0;
    bool exists = (RegQueryValueExW(hKey, kAutoStartValueName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS
            && cb > 0);
    RegCloseKey(hKey);
    return exists;
}

bool setAutoStartEnabled(bool enable)
{
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kAutoStartRunKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr,
                &hKey, nullptr) != ERROR_SUCCESS || !hKey) {
        return false;
    }
    bool ok = false;
    if (enable) {
        wchar_t exe[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring val = std::wstring(L"\"") + exe + L"\" --minimized";
        ok = (RegSetValueExW(hKey, kAutoStartValueName, 0, REG_SZ,
                      reinterpret_cast<const BYTE *>(val.c_str()),
                      static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
    } else {
        LONG rc = RegDeleteValueW(hKey, kAutoStartValueName);
        ok = (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND);
    }
    RegCloseKey(hKey);
    return ok;
}

std::vector<std::wstring> listRunningProcessNames()
{
    std::set<std::wstring> unique;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.szExeFile[0] != L'\0') {
                    unique.insert(pe.szExeFile);
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    return std::vector<std::wstring>(unique.begin(), unique.end());
}

void addListViewColumn(HWND hLv, int idx, const wchar_t *text, int width)
{
    LVCOLUMNW col {};
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = const_cast<wchar_t *>(text);
    col.cx = width;
    col.iSubItem = idx;
    ListView_InsertColumn(hLv, idx, &col);
}

void setListViewCell(HWND hLv, int row, int col, const std::wstring &text)
{
    LVITEMW item {};
    item.iItem = row;
    item.iSubItem = col;
    item.pszText = const_cast<wchar_t *>(text.c_str());
    if (col == 0) {
        item.mask = LVIF_TEXT;
        ListView_InsertItem(hLv, &item);
    } else {
        ListView_SetItemText(hLv, row, col, const_cast<wchar_t *>(text.c_str()));
    }
}

std::wstring getWindowTextWStr(HWND h)
{
    if (!h) return {};
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring s(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(h, s.data(), len + 1);
    s.resize(static_cast<size_t>(len));
    return s;
}

// =========================================================================
// Pure Win32 Modal Dialog #1: Manual Add Popup Rule
// =========================================================================
struct ManualRuleDialogData {
    HFONT hFont = nullptr;
    bool accepted = false;
    PopupRule resultRule;

    HWND hEditName = nullptr;
    HWND hCmbProc = nullptr;
    HWND hEditPath = nullptr;
    HWND hEditClass = nullptr;
    HWND hEditTitle = nullptr;
    HWND hChkCorner = nullptr;
    HWND hChkBorderless = nullptr;
    HWND hChkTerminate = nullptr;
};

constexpr int kDlgRuleBrowse = 3101;
constexpr int kDlgRuleOk = 3102;
constexpr int kDlgRuleCancel = 3103;

LRESULT CALLBACK manualRuleDlgProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    auto *d = reinterpret_cast<ManualRuleDialogData *>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
        d = reinterpret_cast<ManualRuleDialogData *>(cs->lpCreateParams);
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(d));
        return TRUE;
    }
    if (!d) return DefWindowProcW(hWnd, msg, wParam, lParam);

    switch (msg) {
    case WM_CREATE: {
        auto mk = [&](const wchar_t *cls, const wchar_t *txt, DWORD st, int x, int y, int w, int h, int id = 0) {
            HWND c = CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | st, x, y, w, h,
                    hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), nullptr, nullptr);
            if (d->hFont) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(d->hFont), TRUE);
            return c;
        };

        mk(L"STATIC", L"规则名称（自定义备注）：", 0, 18, 16, 460, 20);
        d->hEditName = mk(L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 18, 38, 464, 26);

        mk(L"STATIC", L"目标进程名（可下拉选择运行中进程，或点右侧浏览 .exe）：", 0, 18, 74, 460, 20);
        d->hCmbProc = CreateWindowExW(0, L"COMBOBOX", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWN | CBS_AUTOHSCROLL,
                18, 96, 372, 220, hWnd, nullptr, nullptr, nullptr);
        if (d->hFont) SendMessageW(d->hCmbProc, WM_SETFONT, reinterpret_cast<WPARAM>(d->hFont), TRUE);
        for (const auto &p : listRunningProcessNames()) {
            SendMessageW(d->hCmbProc, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(p.c_str()));
        }
        mk(L"BUTTON", L"浏览 .exe...", WS_TABSTOP | BS_PUSHBUTTON, 398, 95, 84, 26, kDlgRuleBrowse);

        mk(L"STATIC", L"程序路径关键词（可选，例如 cdheheyoudun）：", 0, 18, 132, 460, 20);
        d->hEditPath = mk(L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 18, 154, 464, 26);

        mk(L"STATIC", L"窗口类名（精确匹配，可选，例如 class_poptips）：", 0, 18, 190, 460, 20);
        d->hEditClass = mk(L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 18, 212, 464, 26);

        mk(L"STATIC", L"窗口标题关键词（可选，例如 热点资讯 / 每日推荐）：", 0, 18, 248, 460, 20);
        d->hEditTitle = mk(L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 18, 270, 464, 26);

        d->hChkBorderless = mk(L"BUTTON", L"仅拦截无边框 / 置顶浮窗（推荐，防误杀主窗口）",
                WS_TABSTOP | BS_AUTOCHECKBOX, 18, 308, 460, 22);
        d->hChkCorner = mk(L"BUTTON", L"仅拦截右下角弹窗",
                WS_TABSTOP | BS_AUTOCHECKBOX, 18, 334, 220, 22);
        d->hChkTerminate = mk(L"BUTTON", L"允许结束纯独立广告进程（非办公/浏览器主程序）",
                WS_TABSTOP | BS_AUTOCHECKBOX, 18, 360, 460, 22);

        mk(L"BUTTON", L"保存规则", WS_TABSTOP | BS_DEFPUSHBUTTON, 286, 398, 94, 30, kDlgRuleOk);
        mk(L"BUTTON", L"取消", WS_TABSTOP | BS_PUSHBUTTON, 388, 398, 94, 30, kDlgRuleCancel);
        return 0;
    }
    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        if (id == kDlgRuleBrowse) {
            wchar_t fileBuf[MAX_PATH] = {};
            OPENFILENAMEW ofn {};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"可执行程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            if (GetOpenFileNameW(&ofn)) {
                std::filesystem::path fp(fileBuf);
                SetWindowTextW(d->hCmbProc, fp.filename().wstring().c_str());
                if (getWindowTextWStr(d->hEditName).empty()) {
                    SetWindowTextW(d->hEditName, (L"拦截 " + fp.filename().wstring()).c_str());
                }
            }
            return 0;
        }
        if (id == kDlgRuleOk) {
            PopupRule r;
            r.name = wideToUtf8(getWindowTextWStr(d->hEditName));
            const std::string proc = toLowerAscii(wideToUtf8(getWindowTextWStr(d->hCmbProc)));
            const std::string pathSub = toLowerAscii(wideToUtf8(getWindowTextWStr(d->hEditPath)));
            const std::string cls = toLowerAscii(wideToUtf8(getWindowTextWStr(d->hEditClass)));
            const std::string title = toLowerAscii(wideToUtf8(getWindowTextWStr(d->hEditTitle)));

            if (!proc.empty()) r.processNamesLower.push_back(proc);
            if (!pathSub.empty()) r.exePathContainsLower.push_back(pathSub);
            if (!cls.empty()) r.classNamesLower.push_back(cls);
            if (!title.empty()) r.titleContainsLower.push_back(title);

            if (r.processNamesLower.empty() && r.exePathContainsLower.empty()
                    && r.classNamesLower.empty() && r.titleContainsLower.empty()) {
                MessageBoxW(hWnd, L"请至少填写进程名、路径关键词、窗口类名或标题关键词中的一项。",
                        L"提示", MB_OK | MB_ICONWARNING);
                return 0;
            }
            if (r.name.empty()) {
                r.name = !proc.empty() ? ("自定义拦截: " + proc)
                        : (!cls.empty() ? ("自定义类名: " + cls) : "自定义弹窗规则");
            }
            r.requireBorderlessOrTopMost = (SendMessageW(d->hChkBorderless, BM_GETCHECK, 0, 0) == BST_CHECKED);
            r.requireBottomRight = (SendMessageW(d->hChkCorner, BM_GETCHECK, 0, 0) == BST_CHECKED);
            r.allowTerminateDedicated = (SendMessageW(d->hChkTerminate, BM_GETCHECK, 0, 0) == BST_CHECKED);
            r.action = "close";
            d->resultRule = std::move(r);
            d->accepted = true;
            DestroyWindow(hWnd);
            return 0;
        }
        if (id == kDlgRuleCancel) {
            DestroyWindow(hWnd);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

bool showManualAddRuleDialog(HWND owner, HFONT hFont, PopupRule &outRule)
{
    static bool s_reg = false;
    constexpr wchar_t kCls[] = L"ZeroPUPManualRuleDlg";
    if (!s_reg) {
        WNDCLASSEXW wc {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = manualRuleDlgProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kCls;
        RegisterClassExW(&wc);
        s_reg = true;
    }

    ManualRuleDialogData data;
    data.hFont = hFont;

    const int w = 516, h = 480;
    RECT rcOwner {};
    GetWindowRect(owner, &rcOwner);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;

    EnableWindow(owner, FALSE);
    HWND hDlg = CreateWindowExW(WS_EX_DLGMODALFRAME, kCls, L"手动添加自定义弹窗拦截规则",
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x, y, w, h, owner, nullptr, GetModuleHandleW(nullptr), &data);

    MSG msg {};
    while (IsWindow(hDlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            DestroyWindow(hDlg);
            break;
        }
        if (!IsDialogMessageW(hDlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);

    if (data.accepted) {
        outRule = std::move(data.resultRule);
        return true;
    }
    return false;
}

// =========================================================================
// Pure Win32 Modal Dialog #2: Windows Toast Ad Notification Auditor
// =========================================================================
struct ToastDlgData {
    HFONT hFont = nullptr;
    GuardFixHklmToastFn guardFixHklm;
    HWND hList = nullptr;
    HWND hStatus = nullptr;
    std::vector<ToastSenderItem> items;
};

constexpr int kDlgToastList = 3201;
constexpr int kDlgToastFix = 3202;
constexpr int kDlgToastRefresh = 3203;
constexpr int kDlgToastClose = 3204;

void populateToastList(ToastDlgData *d)
{
    ListView_DeleteAllItems(d->hList);
    d->items = ToastAuditor::scan();
    for (int i = 0; i < static_cast<int>(d->items.size()); ++i) {
        const auto &it = d->items[static_cast<size_t>(i)];
        std::wstring status;
        if (it.showInSettingsHidden && !it.notificationsDisabled) status = L"⚠ 恶意隐藏关闭开关";
        else if (it.notificationsDisabled) status = L"已静音";
        else if (it.knownAdSender) status = L"疑似广告推送";
        else status = L"允许通知";

        setListViewCell(d->hList, i, 0, status);
        setListViewCell(d->hList, i, 1, utf8ToWide(it.appId));
        setListViewCell(d->hList, i, 2, utf8ToWide(it.displayName.empty() ? "-" : it.displayName));
        setListViewCell(d->hList, i, 3, utf8ToWide(it.hive));
    }
    SetWindowTextW(d->hStatus,
            (L"已扫描到 " + std::to_wstring(d->items.size())
             + L" 个非核心系统通知源。选中目标点「恢复开关并彻底静音」即可屏蔽搜狗等系统 Toast 广告（经 GuardSvc 免 UAC 修复）。").c_str());
}

LRESULT CALLBACK toastDlgProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    auto *d = reinterpret_cast<ToastDlgData *>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
        d = reinterpret_cast<ToastDlgData *>(cs->lpCreateParams);
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(d));
        return TRUE;
    }
    if (!d) return DefWindowProcW(hWnd, msg, wParam, lParam);

    switch (msg) {
    case WM_CREATE: {
        auto mkBtn = [&](const wchar_t *txt, int x, int y, int w, int h, int id) {
            HWND b = CreateWindowExW(0, L"BUTTON", txt, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                    x, y, w, h, hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), nullptr, nullptr);
            if (d->hFont) SendMessageW(b, WM_SETFONT, reinterpret_cast<WPARAM>(d->hFont), TRUE);
            return b;
        };
        d->hStatus = CreateWindowExW(0, L"STATIC", L"正在扫描系统 Toast 通知注册项...",
                WS_CHILD | WS_VISIBLE, 14, 12, 652, 34, hWnd, nullptr, nullptr, nullptr);
        if (d->hFont) SendMessageW(d->hStatus, WM_SETFONT, reinterpret_cast<WPARAM>(d->hFont), TRUE);

        d->hList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                14, 52, 652, 300, hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(kDlgToastList)),
                nullptr, nullptr);
        ListView_SetExtendedListViewStyle(d->hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        if (d->hFont) SendMessageW(d->hList, WM_SETFONT, reinterpret_cast<WPARAM>(d->hFont), TRUE);
        addListViewColumn(d->hList, 0, L"状态", 140);
        addListViewColumn(d->hList, 1, L"AppUserModelId", 290);
        addListViewColumn(d->hList, 2, L"显示名称", 145);
        addListViewColumn(d->hList, 3, L"注册表", 60);

        mkBtn(L"恢复开关并彻底静音", 14, 362, 165, 30, kDlgToastFix);
        mkBtn(L"刷新列表", 188, 362, 92, 30, kDlgToastRefresh);
        mkBtn(L"关闭", 574, 362, 92, 30, kDlgToastClose);

        populateToastList(d);
        return 0;
    }
    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        if (id == kDlgToastRefresh) {
            populateToastList(d);
            return 0;
        }
        if (id == kDlgToastFix) {
            int sel = ListView_GetNextItem(d->hList, -1, LVNI_SELECTED);
            if (sel < 0 || static_cast<size_t>(sel) >= d->items.size()) {
                MessageBoxW(hWnd, L"请先在列表中选中一个要屏蔽的系统通知源。", L"提示", MB_OK | MB_ICONINFORMATION);
                return 0;
            }
            std::string summary;
            bool ok = ToastAuditor::muteAndRestoreVisibility(
                    d->items[static_cast<size_t>(sel)], d->guardFixHklm, summary);
            MessageBoxW(hWnd, utf8ToWide(summary).c_str(),
                    ok ? L"操作成功" : L"操作提示", MB_OK | (ok ? MB_ICONINFORMATION : MB_ICONWARNING));
            populateToastList(d);
            return 0;
        }
        if (id == kDlgToastClose) {
            DestroyWindow(hWnd);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

void showToastAuditorDialog(HWND owner, HFONT hFont, const GuardFixHklmToastFn &guardFixHklm)
{
    if (!ToastAuditor::isWindows10OrNewer()) {
        MessageBoxW(owner,
                L"当前为 Windows 7 / 8 系统，不含 Windows 10/11 现代通知中心（Toast）。\n"
                L"本系统上的桌面广告弹窗均由主窗口的实时拦截与抓窗规则直接处理。",
                L"Toast 广告治理", MB_OK | MB_ICONINFORMATION);
        return;
    }

    static bool s_reg = false;
    constexpr wchar_t kCls[] = L"ZeroPUPToastAuditDlg";
    if (!s_reg) {
        WNDCLASSEXW wc {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = toastDlgProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kCls;
        RegisterClassExW(&wc);
        s_reg = true;
    }

    ToastDlgData data;
    data.hFont = hFont;
    data.guardFixHklm = guardFixHklm;

    const int w = 696, h = 442;
    RECT rcOwner {};
    GetWindowRect(owner, &rcOwner);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;

    EnableWindow(owner, FALSE);
    HWND hDlg = CreateWindowExW(WS_EX_DLGMODALFRAME, kCls, L"Windows 系统通知（Toast）广告治理",
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x, y, w, h, owner, nullptr, GetModuleHandleW(nullptr), &data);

    MSG msg {};
    while (IsWindow(hDlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            DestroyWindow(hDlg);
            break;
        }
        if (!IsDialogMessageW(hDlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
}

// =========================================================================
// Main Pure Win32 Application Controller
// =========================================================================
struct MainAppState {
    HINSTANCE hInst = nullptr;
    HWND hMain = nullptr;
    HWND hStatusLbl = nullptr;
    HWND hBackendLbl = nullptr;
    HWND hBtnToggle = nullptr;
    HWND hBtnPick = nullptr;
    HWND hBtnAddRule = nullptr;
    HWND hBtnToast = nullptr;
    HWND hChkAutoStart = nullptr;
    HWND hTab = nullptr;
    HWND hListHistory = nullptr;
    HWND hListRules = nullptr;
    HWND hListRecent = nullptr;
    HWND hAct1 = nullptr;
    HWND hAct2 = nullptr;
    HWND hAct3 = nullptr;
    HWND hAct4 = nullptr;

    // Crosshair picker overlay windows (WS_EX_NOACTIVATE — never steal focus from ads!)
    HWND hBorderOverlay = nullptr;
    HWND hHudOverlay = nullptr;
    bool pickingMode = false;
    HWND lastHoverTarget = nullptr;
    HCURSOR hCrossCursor = nullptr;

    HFONT hFont = nullptr;
    HFONT hBoldFont = nullptr;
    HICON hAppIcon = nullptr;
    NOTIFYICONDATAW nid {};
    bool trayAdded = false;
    bool reallyExit = false;

    int activeTab = 0; // 0=History, 1=Rules, 2=Recent
    PopupEngine engine;
    PopupMonitor monitor;
    std::vector<PopupBlockRecord> cachedHistory;
    std::vector<PopupRule> cachedRules;
    std::vector<PopupWindowSnapshot> cachedRecent;

    GuardTerminateAdFn guardTerminateFn;
    GuardFixHklmToastFn guardFixToastFn;
};

LRESULT CALLBACK borderOverlayProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps {};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc {};
        GetClientRect(hWnd, &rc);
        HBRUSH br = CreateSolidBrush(RGB(220, 38, 38));
        FillRect(hdc, &rc, br);
        DeleteObject(br);
        EndPaint(hWnd, &ps);
        return 0;
    }
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

LRESULT CALLBACK hudOverlayProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps {};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc {};
        GetClientRect(hWnd, &rc);
        HBRUSH bg = CreateSolidBrush(RGB(24, 24, 27));
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);
        HBRUSH bd = CreateSolidBrush(RGB(220, 38, 38));
        FrameRect(hdc, &rc, bd);
        DeleteObject(bd);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(250, 250, 250));
        HFONT f = reinterpret_cast<HFONT>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
        HGDIOBJ old = f ? SelectObject(hdc, f) : nullptr;
        std::wstring txt = getWindowTextWStr(hWnd);
        RECT tr = rc;
        InflateRect(&tr, -12, -4);
        DrawTextW(hdc, txt.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (old) SelectObject(hdc, old);
        EndPaint(hWnd, &ps);
        return 0;
    }
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

void updateStatusHeader(MainAppState *st)
{
    const bool en = st->monitor.isEnabled();
    const uint64_t cnt = st->engine.totalBlockedCount();
    std::wstring line1 = (en ? L"● 弹窗实时拦截运行中" : L"○ 弹窗拦截已暂停")
            + std::wstring(L"   |   累计拦截: ") + std::to_wstring(cnt) + L" 次"
            + L"   |   全局无焦点瞬时抓窗热键: Ctrl+Shift+X";
    SetWindowTextW(st->hStatusLbl, line1.c_str());

    std::wstring line2 = L"防删加固: ";
    if (st->engine.syncedWithGuardSvc()) {
        line2 += L"已联动 ZeroPUPGuardSvc（免 UAC 高权限处置 + SYSTEM 规则库防删自愈）";
    } else {
        line2 += L"独立便携模式（编译期内置规则兜底";
        if (st->engine.isUserFileLocked()) line2 += L" + 运行期防删文件锁";
        line2 += L" + 冗余镜像）";
    }
    if (st->engine.usedEmbeddedFallback()) {
        line2 += L"  [已触发内置规则自愈兜底]";
    }
    SetWindowTextW(st->hBackendLbl, line2.c_str());
    SetWindowTextW(st->hBtnToggle, en ? L"暂停拦截" : L"开启拦截");
}

void refreshLists(MainAppState *st)
{
    updateStatusHeader(st);

    // Tab 0: History
    st->cachedHistory = st->engine.history();
    ListView_DeleteAllItems(st->hListHistory);
    for (int i = 0; i < static_cast<int>(st->cachedHistory.size()); ++i) {
        const auto &h = st->cachedHistory[static_cast<size_t>(i)];
        setListViewCell(st->hListHistory, i, 0, utf8ToWide(h.timestamp));
        setListViewCell(st->hListHistory, i, 1, utf8ToWide(h.processName));
        setListViewCell(st->hListHistory, i, 2, h.className);
        setListViewCell(st->hListHistory, i, 3, utf8ToWide(h.ruleName));
        setListViewCell(st->hListHistory, i, 4, utf8ToWide(h.actionTaken));
    }

    // Tab 1: Rules
    st->cachedRules = st->engine.allRules();
    ListView_DeleteAllItems(st->hListRules);
    for (int i = 0; i < static_cast<int>(st->cachedRules.size()); ++i) {
        const auto &r = st->cachedRules[static_cast<size_t>(i)];
        std::string procs;
        for (size_t j = 0; j < r.processNamesLower.size(); ++j) {
            if (j) procs += ", ";
            procs += r.processNamesLower[j];
        }
        std::string clss;
        for (size_t j = 0; j < r.classNamesLower.size(); ++j) {
            if (j) clss += ", ";
            clss += r.classNamesLower[j];
        }
        setListViewCell(st->hListRules, i, 0, r.enabled ? L"✓ 启用" : L"✕ 停用");
        setListViewCell(st->hListRules, i, 1, utf8ToWide(r.name));
        setListViewCell(st->hListRules, i, 2, utf8ToWide(procs.empty() ? "*" : procs));
        setListViewCell(st->hListRules, i, 3, utf8ToWide(clss.empty() ? "*" : clss));
        setListViewCell(st->hListRules, i, 4, r.builtIn ? L"内置防删" : L"用户自定义");
    }

    // Tab 2: Recent floating windows
    st->cachedRecent = st->engine.recentFloatingCandidates();
    ListView_DeleteAllItems(st->hListRecent);
    for (int i = 0; i < static_cast<int>(st->cachedRecent.size()); ++i) {
        const auto &c = st->cachedRecent[static_cast<size_t>(i)];
        std::wstring sizeStr = std::to_wstring(c.width()) + L"×" + std::to_wstring(c.height())
                + (c.isBottomRightCorner ? L" [右下角]" : (c.isTopMost ? L" [置顶]" : L""));
        setListViewCell(st->hListRecent, i, 0, utf8ToWide(c.capturedAt));
        setListViewCell(st->hListRecent, i, 1, utf8ToWide(c.processNameLower));
        setListViewCell(st->hListRecent, i, 2, c.className);
        setListViewCell(st->hListRecent, i, 3, c.title.empty() ? L"(无标题)" : c.title);
        setListViewCell(st->hListRecent, i, 4, sizeStr);
    }
}

void switchActiveTab(MainAppState *st, int tabIdx)
{
    st->activeTab = tabIdx;
    ShowWindow(st->hListHistory, tabIdx == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(st->hListRules, tabIdx == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(st->hListRecent, tabIdx == 2 ? SW_SHOW : SW_HIDE);

    if (tabIdx == 0) {
        SetWindowTextW(st->hAct1, L"放行此弹窗（加白名单）");
        SetWindowTextW(st->hAct2, L"定位所在目录");
        SetWindowTextW(st->hAct3, L"清空拦截记录");
        ShowWindow(st->hAct1, SW_SHOW);
        ShowWindow(st->hAct2, SW_SHOW);
        ShowWindow(st->hAct3, SW_SHOW);
        ShowWindow(st->hAct4, SW_HIDE);
    } else if (tabIdx == 1) {
        SetWindowTextW(st->hAct1, L"启用 / 停用选中规则");
        SetWindowTextW(st->hAct2, L"删除自定义规则");
        SetWindowTextW(st->hAct3, L"导出自定义规则");
        SetWindowTextW(st->hAct4, L"导入规则 JSON");
        ShowWindow(st->hAct1, SW_SHOW);
        ShowWindow(st->hAct2, SW_SHOW);
        ShowWindow(st->hAct3, SW_SHOW);
        ShowWindow(st->hAct4, SW_SHOW);
    } else {
        SetWindowTextW(st->hAct1, L"一键拦截此类弹窗");
        SetWindowTextW(st->hAct2, L"刷新近期浮窗");
        ShowWindow(st->hAct1, SW_SHOW);
        ShowWindow(st->hAct2, SW_SHOW);
        ShowWindow(st->hAct3, SW_HIDE);
        ShowWindow(st->hAct4, SW_HIDE);
    }
}

void updateBorderOverlay(MainAppState *st, HWND targetHwnd)
{
    if (!st->hBorderOverlay) return;
    if (!targetHwnd || !IsWindow(targetHwnd)) {
        ShowWindow(st->hBorderOverlay, SW_HIDE);
        return;
    }
    RECT rc {};
    if (!GetWindowRect(targetHwnd, &rc) || rc.right <= rc.left || rc.bottom <= rc.top) {
        ShowWindow(st->hBorderOverlay, SW_HIDE);
        return;
    }
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    SetWindowPos(st->hBorderOverlay, HWND_TOPMOST, rc.left, rc.top, w, h,
            SWP_NOACTIVATE | SWP_SHOWWINDOW);

    // Hollow 4px crimson border via SetWindowRgn (zero screen DC flicker on Win7~Win11!)
    HRGN rOuter = CreateRectRgn(0, 0, w, h);
    HRGN rInner = CreateRectRgn(4, 4, std::max(4, w - 4), std::max(4, h - 4));
    CombineRgn(rOuter, rOuter, rInner, RGN_DIFF);
    DeleteObject(rInner);
    SetWindowRgn(st->hBorderOverlay, rOuter, TRUE);
    InvalidateRect(st->hBorderOverlay, nullptr, TRUE);
}

void confirmAndBlockPickedWindow(MainAppState *st, HWND targetHwnd)
{
    PopupWindowSnapshot snap;
    if (!targetHwnd || !captureWindowSnapshot(targetHwnd, snap)) {
        MessageBoxW(st->hMain, L"未能读取鼠标下方的窗口信息（可能已关闭）。\n提示：请切换到「近期浮窗」页签查看并一键拉黑！",
                L"抓窗提示", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (PopupEngine::isProtectedSystemWindow(snap)) {
        MessageBoxW(st->hMain,
                (L"出于系统安全保护，已拒绝拦截受保护的系统窗口：\n\n"
                 L"进程: " + utf8ToWide(snap.processNameLower) + L"\n"
                 L"类名: " + snap.className + L"\n\n"
                 L"注：如果这是 Windows 10/11 右下角系统通知（如搜狗广告 Toast），\n"
                 L"请点击顶部「Toast 广告治理」按钮一键静音！").c_str(),
                L"受保护系统窗口", MB_OK | MB_ICONWARNING);
        return;
    }

    std::wstring info = L"确认将以下弹窗加入永久拦截规则，并立即关闭该窗口？\n\n"
            + std::wstring(L"进程名: ") + utf8ToWide(snap.processNameLower) + L"\n"
            + L"程序路径: " + (snap.exePath.empty() ? L"(未知)" : snap.exePath) + L"\n"
            + L"窗口类名: " + snap.className + L"\n"
            + L"窗口标题: " + (snap.title.empty() ? L"(无标题)" : snap.title) + L"\n"
            + L"窗口尺寸: " + std::to_wstring(snap.width()) + L" × " + std::to_wstring(snap.height()) + L"\n\n"
            + L"（拦截方式为温和关窗，不会强杀主程序；随时可在「拦截规则」中停用或删除）";

    if (MessageBoxW(st->hMain, info.c_str(), L"确认添加弹窗拦截规则",
                MB_YESNO | MB_ICONQUESTION | MB_TOPMOST) == IDYES) {
        PopupRule rule = PopupEngine::buildUserRuleFromSnapshot(snap);
        std::string err;
        if (st->engine.addUserRule(rule, err)) {
            st->monitor.inspectAndHandleWindow(targetHwnd);
            refreshLists(st);
        } else {
            MessageBoxW(st->hMain, utf8ToWide(err).c_str(), L"保存失败", MB_OK | MB_ICONERROR);
        }
    }
}

void stopPickingMode(MainAppState *st, bool restoreMain)
{
    if (!st->pickingMode) return;
    st->pickingMode = false;
    KillTimer(st->hMain, kTimerPicker);
    ReleaseCapture();
    if (st->hBorderOverlay) ShowWindow(st->hBorderOverlay, SW_HIDE);
    if (st->hHudOverlay) ShowWindow(st->hHudOverlay, SW_HIDE);
    st->lastHoverTarget = nullptr;
    if (restoreMain) {
        ShowWindow(st->hMain, SW_RESTORE);
        SetForegroundWindow(st->hMain);
    }
}

void startPickingMode(MainAppState *st)
{
    if (st->pickingMode) return;
    st->pickingMode = true;
    st->lastHoverTarget = nullptr;

    ShowWindow(st->hMain, SW_MINIMIZE);

    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int hudW = std::min(760, sw - 40);
    SetWindowPos(st->hHudOverlay, HWND_TOPMOST, (sw - hudW) / 2, 16, hudW, 38,
            SWP_NOACTIVATE | SWP_SHOWWINDOW);
    SetWindowTextW(st->hHudOverlay,
            L"🎯 定位抓窗模式：移动鼠标框选垃圾弹窗，按左键确认捕获（按 ESC 取消）");
    InvalidateRect(st->hHudOverlay, nullptr, TRUE);

    SetCapture(st->hMain);
    SetCursor(st->hCrossCursor);
    SetTimer(st->hMain, kTimerPicker, 40, nullptr);
}

void layoutMainControls(MainAppState *st, int cx, int cy)
{
    MoveWindow(st->hStatusLbl, 14, 12, cx - 28, 22, TRUE);
    MoveWindow(st->hBackendLbl, 14, 34, cx - 28, 20, TRUE);

    int bx = 14;
    MoveWindow(st->hBtnToggle, bx, 62, 92, 30, TRUE); bx += 100;
    MoveWindow(st->hBtnPick, bx, 62, 178, 30, TRUE); bx += 186;
    MoveWindow(st->hBtnAddRule, bx, 62, 114, 30, TRUE); bx += 122;
    MoveWindow(st->hBtnToast, bx, 62, 118, 30, TRUE); bx += 126;
    MoveWindow(st->hChkAutoStart, bx, 66, 120, 24, TRUE);

    const int tabTop = 104;
    const int tabH = std::max(160, cy - tabTop - 52);
    MoveWindow(st->hTab, 12, tabTop, cx - 24, tabH, TRUE);

    RECT tr { 12, tabTop, cx - 12, tabTop + tabH };
    TabCtrl_AdjustRect(st->hTab, FALSE, &tr);
    MoveWindow(st->hListHistory, tr.left + 4, tr.top + 4, tr.right - tr.left - 8, tr.bottom - tr.top - 8, TRUE);
    MoveWindow(st->hListRules, tr.left + 4, tr.top + 4, tr.right - tr.left - 8, tr.bottom - tr.top - 8, TRUE);
    MoveWindow(st->hListRecent, tr.left + 4, tr.top + 4, tr.right - tr.left - 8, tr.bottom - tr.top - 8, TRUE);

    const int ay = cy - 40;
    MoveWindow(st->hAct1, 14, ay, 170, 28, TRUE);
    MoveWindow(st->hAct2, 192, ay, 130, 28, TRUE);
    MoveWindow(st->hAct3, 330, ay, 130, 28, TRUE);
    MoveWindow(st->hAct4, 468, ay, 120, 28, TRUE);
}

void showTrayMenu(MainAppState *st)
{
    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, kTrayOpen, L"打开 ZeroPUP 弹窗拦截器");
    AppendMenuW(hMenu, MF_STRING, kTrayPick, L"定位抓窗拦截 (Ctrl+Shift+X)");
    AppendMenuW(hMenu, MF_STRING, kTrayAddRule, L"手动添加拦截规则...");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hMenu, MF_STRING, kTrayToggle,
            st->monitor.isEnabled() ? L"暂停弹窗拦截" : L"恢复弹窗拦截");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hMenu, MF_STRING, kTrayExit, L"退出弹窗拦截器");

    POINT pt {};
    GetCursorPos(&pt);
    SetForegroundWindow(st->hMain);
    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, st->hMain, nullptr);
    DestroyMenu(hMenu);
}

LRESULT CALLBACK mainWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    auto *st = reinterpret_cast<MainAppState *>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
        st = reinterpret_cast<MainAppState *>(cs->lpCreateParams);
        SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hMain = hWnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hWnd, msg, wParam, lParam);

    switch (msg) {
    case WM_CREATE: {
        st->hFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
        st->hBoldFont = CreateFontW(-15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
        st->hCrossCursor = LoadCursorW(nullptr, IDC_CROSS);

        auto mk = [&](const wchar_t *cls, const wchar_t *txt, DWORD style, int id, HFONT f) {
            HWND c = CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | style,
                    0, 0, 10, 10, hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), st->hInst, nullptr);
            if (f) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
            return c;
        };

        st->hStatusLbl = mk(L"STATIC", L"正在初始化...", 0, 0, st->hBoldFont);
        st->hBackendLbl = mk(L"STATIC", L"", 0, 0, st->hFont);
        st->hBtnToggle = mk(L"BUTTON", L"暂停拦截", WS_TABSTOP | BS_PUSHBUTTON, kIdBtnToggle, st->hFont);
        st->hBtnPick = mk(L"BUTTON", L"定位抓窗 (Ctrl+Shift+X)", WS_TABSTOP | BS_DEFPUSHBUTTON, kIdBtnPick, st->hFont);
        st->hBtnAddRule = mk(L"BUTTON", L"手动添加规则", WS_TABSTOP | BS_PUSHBUTTON, kIdBtnAddRule, st->hFont);
        st->hBtnToast = mk(L"BUTTON", L"Toast 广告治理", WS_TABSTOP | BS_PUSHBUTTON, kIdBtnToast, st->hFont);
        st->hChkAutoStart = mk(L"BUTTON", L"开机自启托盘", WS_TABSTOP | BS_AUTOCHECKBOX, kIdChkAutoStart, st->hFont);
        SendMessageW(st->hChkAutoStart, BM_SETCHECK, isAutoStartEnabled() ? BST_CHECKED : BST_UNCHECKED, 0);

        st->hTab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                0, 0, 10, 10, hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(kIdTabMain)), st->hInst, nullptr);
        SendMessageW(st->hTab, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);
        auto addTab = [&](int idx, const wchar_t *label) {
            TCITEMW ti {};
            ti.mask = TCIF_TEXT;
            ti.pszText = const_cast<wchar_t *>(label);
            TabCtrl_InsertItem(st->hTab, idx, &ti);
        };
        addTab(0, L"拦截记录");
        addTab(1, L"拦截规则");
        addTab(2, L"近期浮窗（手动拉黑）");

        auto mkLv = [&](int id) {
            HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                    0, 0, 10, 10, hWnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), st->hInst, nullptr);
            ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFont), TRUE);
            return lv;
        };

        st->hListHistory = mkLv(kIdListHistory);
        addListViewColumn(st->hListHistory, 0, L"时间", 142);
        addListViewColumn(st->hListHistory, 1, L"进程名", 130);
        addListViewColumn(st->hListHistory, 2, L"窗口类名", 145);
        addListViewColumn(st->hListHistory, 3, L"命中规则", 190);
        addListViewColumn(st->hListHistory, 4, L"处置方式", 120);

        st->hListRules = mkLv(kIdListRules);
        addListViewColumn(st->hListRules, 0, L"状态", 70);
        addListViewColumn(st->hListRules, 1, L"规则名称", 230);
        addListViewColumn(st->hListRules, 2, L"目标进程", 160);
        addListViewColumn(st->hListRules, 3, L"窗口类名", 145);
        addListViewColumn(st->hListRules, 4, L"来源", 95);

        st->hListRecent = mkLv(kIdListRecent);
        addListViewColumn(st->hListRecent, 0, L"捕获时间", 140);
        addListViewColumn(st->hListRecent, 1, L"进程名", 130);
        addListViewColumn(st->hListRecent, 2, L"窗口类名", 145);
        addListViewColumn(st->hListRecent, 3, L"窗口标题", 180);
        addListViewColumn(st->hListRecent, 4, L"尺寸 / 位置", 125);

        st->hAct1 = mk(L"BUTTON", L"", WS_TABSTOP | BS_PUSHBUTTON, kIdAct1, st->hFont);
        st->hAct2 = mk(L"BUTTON", L"", WS_TABSTOP | BS_PUSHBUTTON, kIdAct2, st->hFont);
        st->hAct3 = mk(L"BUTTON", L"", WS_TABSTOP | BS_PUSHBUTTON, kIdAct3, st->hFont);
        st->hAct4 = mk(L"BUTTON", L"", WS_TABSTOP | BS_PUSHBUTTON, kIdAct4, st->hFont);

        // Create crosshair border & non-activating HUD overlays
        WNDCLASSEXW wcB {};
        wcB.cbSize = sizeof(wcB);
        wcB.lpfnWndProc = borderOverlayProc;
        wcB.hInstance = st->hInst;
        wcB.lpszClassName = L"ZeroPUPPickerBorderOverlay";
        RegisterClassExW(&wcB);

        WNDCLASSEXW wcH {};
        wcH.cbSize = sizeof(wcH);
        wcH.lpfnWndProc = hudOverlayProc;
        wcH.hInstance = st->hInst;
        wcH.lpszClassName = L"ZeroPUPPickerHudOverlay";
        RegisterClassExW(&wcH);

        st->hBorderOverlay = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE,
                L"ZeroPUPPickerBorderOverlay", L"", WS_POPUP,
                0, 0, 100, 100, nullptr, nullptr, st->hInst, nullptr);
        st->hHudOverlay = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE,
                L"ZeroPUPPickerHudOverlay", L"", WS_POPUP,
                0, 0, 600, 38, nullptr, nullptr, st->hInst, nullptr);
        SetWindowLongPtrW(st->hHudOverlay, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st->hBoldFont));

        // System tray icon
        st->nid.cbSize = sizeof(st->nid);
        st->nid.hWnd = hWnd;
        st->nid.uID = 1;
        st->nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        st->nid.uCallbackMessage = kMsgTray;
        st->nid.hIcon = st->hAppIcon ? st->hAppIcon : LoadIconW(nullptr, IDI_SHIELD);
        wcscpy_s(st->nid.szTip, L"ZeroPUP 弹窗拦截器 (Ctrl+Shift+X 瞬时抓窗)");
        st->trayAdded = (Shell_NotifyIconW(NIM_ADD, &st->nid) != FALSE);

        // Register global no-focus instant pick hotkey: Ctrl+Shift+X (Win7+ MOD_NOREPEAT)
        RegisterHotKey(hWnd, kHotkeyInstantPick, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, 'X');

        switchActiveTab(st, 0);
        refreshLists(st);

        SetTimer(hWnd, kTimerMonitor, 200, nullptr);
        SetTimer(hWnd, kTimerHealth, 5000, nullptr);
        return 0;
    }
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) {
            layoutMainControls(st, LOWORD(lParam), HIWORD(lParam));
        }
        return 0;
    case WM_GETMINMAXINFO: {
        auto *mmi = reinterpret_cast<MINMAXINFO *>(lParam);
        mmi->ptMinTrackSize.x = 720;
        mmi->ptMinTrackSize.y = 460;
        return 0;
    }
    case WM_HOTKEY:
        if (wParam == kHotkeyInstantPick) {
            // Instant no-focus grab of whatever popup is under the mouse right now!
            POINT pt {};
            GetCursorPos(&pt);
            HWND target = findTopWindowAtPoint(pt, hWnd);
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
            confirmAndBlockPickedWindow(st, target);
            return 0;
        }
        break;
    case WM_TIMER:
        if (wParam == kTimerMonitor) {
            st->monitor.onTimerTick();
        } else if (wParam == kTimerHealth) {
            if (st->engine.verifyAndHealLocalFiles()) {
                updateStatusHeader(st);
            }
        } else if (wParam == kTimerPicker && st->pickingMode) {
            if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) {
                stopPickingMode(st, true);
                return 0;
            }
            POINT pt {};
            GetCursorPos(&pt);
            HWND target = findTopWindowAtPoint(pt, hWnd);
            if (target != st->lastHoverTarget) {
                st->lastHoverTarget = target;
                updateBorderOverlay(st, target);
                PopupWindowSnapshot snap;
                if (target && captureWindowSnapshot(target, snap)) {
                    std::wstring hud = L"🎯 左键确认拦截 / ESC 取消  |  "
                            + utf8ToWide(snap.processNameLower)
                            + L"  [" + snap.className + L"]  "
                            + (snap.title.empty() ? L"" : (L"“" + snap.title.substr(0, 28) + L"”"));
                    SetWindowTextW(st->hHudOverlay, hud.c_str());
                } else {
                    SetWindowTextW(st->hHudOverlay,
                            L"🎯 定位抓窗模式：移动鼠标框选垃圾弹窗，按左键确认（ESC 取消）");
                }
                InvalidateRect(st->hHudOverlay, nullptr, TRUE);
            }
        }
        return 0;
    case WM_LBUTTONDOWN:
        if (st->pickingMode) {
            POINT pt {};
            GetCursorPos(&pt);
            HWND target = findTopWindowAtPoint(pt, hWnd);
            stopPickingMode(st, true);
            confirmAndBlockPickedWindow(st, target);
            return 0;
        }
        break;
    case WM_RBUTTONDOWN:
    case WM_CAPTURECHANGED:
        if (st->pickingMode) {
            stopPickingMode(st, true);
            return 0;
        }
        break;
    case WM_SETCURSOR:
        if (st->pickingMode) {
            SetCursor(st->hCrossCursor);
            return TRUE;
        }
        break;
    case WM_NOTIFY: {
        auto *nm = reinterpret_cast<NMHDR *>(lParam);
        if (nm && nm->idFrom == kIdTabMain && nm->code == TCN_SELCHANGE) {
            int sel = TabCtrl_GetCurSel(st->hTab);
            switchActiveTab(st, sel);
            refreshLists(st);
            return 0;
        }
        break;
    }
    case kMsgShowPopupBlocker:
        ShowWindow(hWnd, SW_RESTORE);
        SetForegroundWindow(hWnd);
        refreshLists(st);
        return 0;
    case kMsgTray:
        if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP) {
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
            refreshLists(st);
        } else if (lParam == WM_RBUTTONUP) {
            showTrayMenu(st);
        }
        return 0;
    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        switch (id) {
        case kIdBtnToggle:
        case kTrayToggle:
            st->monitor.setEnabled(!st->monitor.isEnabled());
            updateStatusHeader(st);
            break;
        case kIdBtnPick:
        case kTrayPick:
            startPickingMode(st);
            break;
        case kIdBtnAddRule:
        case kTrayAddRule: {
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
            PopupRule newRule;
            if (showManualAddRuleDialog(hWnd, st->hFont, newRule)) {
                std::string err;
                if (st->engine.addUserRule(std::move(newRule), err)) {
                    refreshLists(st);
                } else {
                    MessageBoxW(hWnd, utf8ToWide(err).c_str(), L"添加失败", MB_OK | MB_ICONERROR);
                }
            }
            break;
        }
        case kIdBtnToast:
            showToastAuditorDialog(hWnd, st->hFont, st->guardFixToastFn);
            break;
        case kIdChkAutoStart: {
            bool checked = (SendMessageW(st->hChkAutoStart, BM_GETCHECK, 0, 0) == BST_CHECKED);
            setAutoStartEnabled(checked);
            break;
        }
        case kTrayOpen:
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);
            refreshLists(st);
            break;
        case kTrayExit:
            st->reallyExit = true;
            DestroyWindow(hWnd);
            break;
        case kIdAct1:
            if (st->activeTab == 0) {
                int sel = ListView_GetNextItem(st->hListHistory, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < st->cachedHistory.size()) {
                    const auto &h = st->cachedHistory[static_cast<size_t>(sel)];
                    st->engine.addAllowRule(h.processName, wideToUtf8(h.className), "用户从拦截记录一键放行");
                    MessageBoxW(hWnd, L"已加入放行白名单，后续不再拦截该弹窗。", L"已放行", MB_OK | MB_ICONINFORMATION);
                }
            } else if (st->activeTab == 1) {
                int sel = ListView_GetNextItem(st->hListRules, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < st->cachedRules.size()) {
                    const auto &r = st->cachedRules[static_cast<size_t>(sel)];
                    st->engine.setRuleEnabled(r.id, !r.enabled);
                    refreshLists(st);
                }
            } else if (st->activeTab == 2) {
                int sel = ListView_GetNextItem(st->hListRecent, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < st->cachedRecent.size()) {
                    const auto &c = st->cachedRecent[static_cast<size_t>(sel)];
                    PopupRule rule = PopupEngine::buildUserRuleFromSnapshot(c);
                    std::string err;
                    if (st->engine.addUserRule(std::move(rule), err)) {
                        MessageBoxW(hWnd, L"已将此类弹窗加入自定义拦截规则！", L"已添加", MB_OK | MB_ICONINFORMATION);
                        refreshLists(st);
                    }
                }
            }
            break;
        case kIdAct2:
            if (st->activeTab == 0) {
                int sel = ListView_GetNextItem(st->hListHistory, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < st->cachedHistory.size()) {
                    const auto &h = st->cachedHistory[static_cast<size_t>(sel)];
                    if (!h.exePath.empty()) {
                        std::wstring arg = L"/select,\"" + h.exePath + L"\"";
                        ShellExecuteW(hWnd, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
                    }
                }
            } else if (st->activeTab == 1) {
                int sel = ListView_GetNextItem(st->hListRules, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < st->cachedRules.size()) {
                    const auto &r = st->cachedRules[static_cast<size_t>(sel)];
                    if (r.builtIn) {
                        MessageBoxW(hWnd, L"内置防删规则不可删除，但可点击「启用 / 停用」临时关闭。",
                                L"提示", MB_OK | MB_ICONINFORMATION);
                    } else if (st->engine.removeUserRule(r.id)) {
                        refreshLists(st);
                    }
                }
            } else if (st->activeTab == 2) {
                refreshLists(st);
            }
            break;
        case kIdAct3:
            if (st->activeTab == 0) {
                st->engine.clearHistory();
                refreshLists(st);
            } else if (st->activeTab == 1) {
                wchar_t outPath[MAX_PATH] = L"zeropup_popup_rules_export.json";
                OPENFILENAMEW ofn {};
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hWnd;
                ofn.lpstrFilter = L"JSON 规则文件 (*.json)\0*.json\0";
                ofn.lpstrFile = outPath;
                ofn.nMaxFile = MAX_PATH;
                ofn.lpstrDefExt = L"json";
                ofn.Flags = OFN_OVERWRITEPROMPT;
                if (GetSaveFileNameW(&ofn)) {
                    if (writeFileUtf8Atomic(outPath, st->engine.exportUserRulesJson())) {
                        MessageBoxW(hWnd, L"自定义规则已成功导出。", L"导出成功", MB_OK | MB_ICONINFORMATION);
                    }
                }
            }
            break;
        case kIdAct4:
            if (st->activeTab == 1) {
                wchar_t inPath[MAX_PATH] = {};
                OPENFILENAMEW ofn {};
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hWnd;
                ofn.lpstrFilter = L"JSON 规则文件 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0";
                ofn.lpstrFile = inPath;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameW(&ofn)) {
                    std::string raw;
                    int count = 0;
                    std::string err;
                    if (readFileUtf8(inPath, raw) && st->engine.importUserRulesJson(raw, count, err)) {
                        refreshLists(st);
                        MessageBoxW(hWnd, (L"成功导入 " + std::to_wstring(count) + L" 条自定义弹窗规则！").c_str(),
                                L"导入成功", MB_OK | MB_ICONINFORMATION);
                    } else {
                        MessageBoxW(hWnd, utf8ToWide(err.empty() ? "读取文件失败" : err).c_str(),
                                L"导入失败", MB_OK | MB_ICONERROR);
                    }
                }
            }
            break;
        }
        return 0;
    }
    case WM_CLOSE:
        if (!st->reallyExit && st->trayAdded) {
            ShowWindow(hWnd, SW_HIDE);
            return 0;
        }
        DestroyWindow(hWnd);
        return 0;
    case WM_DESTROY:
        stopPickingMode(st, false);
        UnregisterHotKey(hWnd, kHotkeyInstantPick);
        KillTimer(hWnd, kTimerMonitor);
        KillTimer(hWnd, kTimerHealth);
        st->monitor.stop();
        if (st->trayAdded) {
            Shell_NotifyIconW(NIM_DELETE, &st->nid);
            st->trayAdded = false;
        }
        if (st->hBorderOverlay) DestroyWindow(st->hBorderOverlay);
        if (st->hHudOverlay) DestroyWindow(st->hHudOverlay);
        if (st->hFont) DeleteObject(st->hFont);
        if (st->hBoldFont) DeleteObject(st->hBoldFont);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

} // namespace

int runPopupBlockerApp(HINSTANCE hInstance, bool startMinimized)
{
    // Win7 SP1+ native DPI awareness (zero Win8.1+ hard imports!)
    SetProcessDPIAware();

    INITCOMMONCONTROLSEX icc {};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    MainAppState st;
    st.hInst = hInstance;
    st.hAppIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));

    // Zero-UAC backend RPC callbacks to ZeroPUPGuardSvc (automatically degrade cleanly when standalone!)
    GuardGetRulesFn guardGet = [](std::string &outJson, std::string &outErr) -> bool {
        minijson::Value res;
        if (!callGuardPipePopupRpc("popup.getUserRules", minijson::Value::object(), res, outErr)) {
            return false;
        }
        outJson = res.get("json").asString();
        return !outJson.empty();
    };
    GuardSaveRulesFn guardSave = [](const std::string &json, std::string &outErr) -> bool {
        minijson::Value p = minijson::Value::object();
        p.set("json", json);
        minijson::Value res;
        return callGuardPipePopupRpc("popup.saveUserRules", p, res, outErr)
                && res.get("ok").asBool(false);
    };
    st.guardTerminateFn = [](DWORD pid, const std::string &ruleId, std::string &outErr) -> bool {
        minijson::Value p = minijson::Value::object();
        p.set("pid", static_cast<int64_t>(pid));
        p.set("rule_id", ruleId);
        minijson::Value res;
        return callGuardPipePopupRpc("popup.terminateElevatedAd", p, res, outErr)
                && res.get("ok").asBool(false);
    };
    st.guardFixToastFn = [](const std::string &appId, std::string &outErr) -> bool {
        minijson::Value p = minijson::Value::object();
        p.set("app_id", appId);
        minijson::Value res;
        return callGuardPipePopupRpc("popup.fixToastVisibility", p, res, outErr)
                && res.get("ok").asBool(false);
    };

    const std::wstring rulesFile = (std::filesystem::path(getRulesDir()) / L"popup_rules.json").wstring();
    const std::wstring localDir = getLocalAppDataZeroPupDir();
    const std::wstring roamDir = getRoamingAppDataZeroPupDir();
    const std::wstring primaryUserFile = (std::filesystem::path(localDir) / L"popup_user_rules.json").wstring();
    const std::wstring mirrorUserFile = roamDir.empty()
            ? std::wstring{}
            : (std::filesystem::path(roamDir) / L".popup_rules_mirror.json").wstring();
    const std::wstring historyFile = (std::filesystem::path(localDir) / L"popup_history.json").wstring();

    st.engine.init(rulesFile, primaryUserFile, mirrorUserFile, historyFile, guardGet, guardSave);

    WNDCLASSEXW wc {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = mainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = st.hAppIcon ? st.hAppIcon : LoadIconW(nullptr, IDI_SHIELD);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kPopupBlockerWndClass;
    RegisterClassExW(&wc);

    const int w = 790, h = 530;
    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);

    HWND hWnd = CreateWindowExW(
            0,
            kPopupBlockerWndClass,
            L"ZeroPUP 弹窗拦截器 v1.1.7.3 (Win7~Win11 通用)",
            WS_OVERLAPPEDWINDOW,
            (sw - w) / 2,
            (sh - h) / 2,
            w,
            h,
            nullptr,
            nullptr,
            hInstance,
            &st);
    if (!hWnd) return 1;

    st.monitor.start(&st.engine, st.guardTerminateFn,
            [&st](const PopupWindowSnapshot &, const PopupRule &, const std::string &, bool) {
                if (st.hMain && IsWindow(st.hMain)) {
                    refreshLists(&st);
                }
            });

    if (!startMinimized) {
        ShowWindow(hWnd, SW_SHOW);
        UpdateWindow(hWnd);
    }

    MSG msg {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

} // namespace zeropup
