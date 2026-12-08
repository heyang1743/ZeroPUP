#include "guard/fs_monitor.h"
#include "common/logger.h"
#include "common/paths.h"

#include <windows.h>

#include <filesystem>

namespace zeropup {

namespace {

bool isWatchedExtension(const std::wstring &path, bool driversOnly)
{
    std::wstring low = toLowerWide(path);
    if (driversOnly) {
        return low.ends_with(L".sys");
    }
    return low.ends_with(L".exe") || low.ends_with(L".msi") || low.ends_with(L".dll")
            || low.ends_with(L".sys") || low.ends_with(L".lnk") || low.ends_with(L".url")
            || low.ends_with(L".pln") || low.ends_with(L".bat") || low.ends_with(L".cmd")
            || low.ends_with(L".ps1") || low.ends_with(L".scr");
}

std::wstring getSystemDriversDir()
{
    wchar_t sysBuf[MAX_PATH] = {};
    UINT len = GetSystemDirectoryW(sysBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return L"C:\\Windows\\System32\\drivers";
    }
    return std::wstring(sysBuf, len) + L"\\drivers";
}

} // namespace

FsMonitor::~FsMonitor()
{
    stop();
}

void FsMonitor::start(const std::vector<std::wstring> &dirs, FileCallback callback)
{
    stop();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_dirs = dirs;
        m_callback = std::move(callback);
        m_recentDebounce.clear();
    }
    if (dirs.empty()) {
        return;
    }

    m_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    m_running.store(true);

    for (const auto &dir : dirs) {
        m_threads.emplace_back(&FsMonitor::watchDirectoryThread, this, dir, true, false);
    }

    // v1.1.4 Tier 0 dedicated non-recursive .sys drop guard on %SystemRoot%\System32\drivers\
    // Catches aggressive PUP drivers (e.g. ttmtor.sys / 2345Base.sys) before StartServiceW loads them.
    std::wstring drvDir = getSystemDriversDir();
    std::error_code ec;
    if (std::filesystem::is_directory(drvDir, ec)) {
        m_threads.emplace_back(&FsMonitor::watchDirectoryThread, this, std::move(drvDir), false, true);
    }
}

void FsMonitor::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }
    if (m_stopEvent) {
        SetEvent(static_cast<HANDLE>(m_stopEvent));
    }
    for (auto &t : m_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_threads.clear();
    if (m_stopEvent) {
        CloseHandle(static_cast<HANDLE>(m_stopEvent));
        m_stopEvent = nullptr;
    }
}

std::vector<std::wstring> FsMonitor::watchedDirs() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_dirs;
}

bool FsMonitor::shouldInspectNow(const std::wstring &fullPath)
{
    const uint64_t now = GetTickCount64();
    const std::wstring key = toLowerWide(fullPath);
    std::lock_guard<std::mutex> lock(m_mutex);

    // Periodic cleanup of stale entries
    if (m_recentDebounce.size() > 512) {
        for (auto it = m_recentDebounce.begin(); it != m_recentDebounce.end();) {
            if (now - it->second > 15000) {
                it = m_recentDebounce.erase(it);
            } else {
                ++it;
            }
        }
    }

    auto it = m_recentDebounce.find(key);
    if (it != m_recentDebounce.end() && (now - it->second) < 3000) {
        return false;
    }
    m_recentDebounce[key] = now;
    return true;
}

void FsMonitor::watchDirectoryThread(std::wstring dirPath, bool recursive, bool driversOnly)
{
    HANDLE hDir = CreateFileW(dirPath.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) {
        logWarn("FsMonitor", "Cannot watch directory: " + wideToUtf8(dirPath));
        return;
    }

    HANDLE ioEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::vector<BYTE> buffer(64 * 1024);

    while (m_running.load()) {
        ResetEvent(ioEvent);
        OVERLAPPED ov {};
        ov.hEvent = ioEvent;

        BOOL ok = ReadDirectoryChangesW(hDir, buffer.data(), static_cast<DWORD>(buffer.size()),
                recursive ? TRUE : FALSE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                nullptr, &ov, nullptr);
        if (!ok) {
            break;
        }

        HANDLE waits[2] = { static_cast<HANDLE>(m_stopEvent), ioEvent };
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 || !m_running.load()) {
            CancelIoEx(hDir, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(hDir, &ov, &dummy, TRUE);
            break;
        }
        if (wr != WAIT_OBJECT_0 + 1) {
            break;
        }

        DWORD bytes = 0;
        if (!GetOverlappedResult(hDir, &ov, &bytes, FALSE) || bytes == 0) {
            continue;
        }

        BYTE *ptr = buffer.data();
        while (true) {
            auto *fni = reinterpret_cast<FILE_NOTIFY_INFORMATION *>(ptr);
            if (fni->Action == FILE_ACTION_ADDED || fni->Action == FILE_ACTION_MODIFIED
                    || fni->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(WCHAR));
                std::wstring full = (std::filesystem::path(dirPath) / rel).wstring();
                if (isWatchedExtension(full, driversOnly) && shouldInspectNow(full)) {
                    // Brief wait so writer finishes flushing small installer/driver/shortcut files
                    Sleep(driversOnly ? 80 : 120);
                    std::error_code ec;
                    if (std::filesystem::is_regular_file(full, ec)) {
                        FileCallback cb;
                        {
                            std::lock_guard<std::mutex> lock(m_mutex);
                            cb = m_callback;
                        }
                        if (cb) {
                            cb(full);
                        }
                    }
                }
            }
            if (fni->NextEntryOffset == 0) {
                break;
            }
            ptr += fni->NextEntryOffset;
        }
    }

    CloseHandle(ioEvent);
    CloseHandle(hDir);
}

} // namespace zeropup
