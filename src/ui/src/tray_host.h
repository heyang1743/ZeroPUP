#pragma once

#include <atomic>
#include <functional>
#include <string>
#include <thread>

// Adapted from user's ZeroWall TrayHost: native Win32 DPI-aware system tray host
// and frameless window subclass (native WM_NCHITTEST drag/resize/Aero Snap + Win11 corners).
class TrayHost
{
public:
    struct Callbacks
    {
        std::function<void()> onShowWindow;
        std::function<void()> onQuickScan;
        std::function<void(bool enabled)> onToggleProtection;
        std::function<void()> onPause15Min;
        std::function<void()> onQuit;
    };

    TrayHost() = default;
    ~TrayHost();

    TrayHost(const TrayHost &) = delete;
    TrayHost &operator=(const TrayHost &) = delete;

    void start(Callbacks callbacks);
    void stop();

    void updateStatus(bool connected, bool protectionEnabled, int alertCount);
    void setChinese(bool zh);
    void showBalloon(const std::wstring &title, const std::wstring &text);

    static void styleTopLevelWindow(bool darkMode, bool maximized = false);
    static void installFramelessSubclass(std::function<void(bool maximized)> onMaximizedChanged);
    static void setFramelessLayoutMetrics(int sidebarWidthLogical, bool modalOpen);
    static void minimizeTopLevelWindow();
    static bool toggleMaximizeTopLevelWindow(bool currentlyMaximized);

private:
    void threadMain();
    void addTrayIcon();
    void removeTrayIcon();
    void showContextMenu();

    static long long __stdcall wndProc(
            void *hwnd, unsigned int msg, unsigned long long wParam, long long lParam);

    Callbacks m_callbacks;
    std::atomic<bool> m_connected { false };
    std::atomic<bool> m_protectionEnabled { true };
    std::atomic<bool> m_stopping { false };
    std::atomic<bool> m_zh { true };
    std::atomic<int> m_alertCount { 0 };

    void *m_hwnd = nullptr;
    void *m_icon = nullptr;
    unsigned int m_taskbarCreatedMsg = 0;
    std::thread m_thread;
};
