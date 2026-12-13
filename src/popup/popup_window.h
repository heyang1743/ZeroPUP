#pragma once

#include "popup/popup_engine.h"
#include "popup/popup_monitor.h"

#include <windows.h>

namespace zeropup {

inline constexpr wchar_t kPopupBlockerWndClass[] = L"ZeroPUPPopupBlockerMainWnd";
inline constexpr UINT kMsgShowPopupBlocker = WM_APP + 41;

int runPopupBlockerApp(HINSTANCE hInstance, bool startMinimized);

} // namespace zeropup
