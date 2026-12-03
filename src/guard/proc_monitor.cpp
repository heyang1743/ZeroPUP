#include "guard/proc_monitor.h"
#include "common/paths.h"

#include <windows.h>
#include <tlhelp32.h>

namespace zeropup {

namespace {

using NtSuspendProcessFn = LONG(NTAPI *)(HANDLE);
using NtResumeProcessFn = LONG(NTAPI *)(HANDLE);

std::unordered_set<uint32_t> snapshotPids()
{
    std::unordered_set<uint32_t> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W pe {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            pids.insert(pe.th32ProcessID);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

std::wstring queryProcessImagePath(uint32_t pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD sz = MAX_PATH * 2;
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &sz)) {
        out = normalizePath(buf);
    }
    CloseHandle(h);
    return out;
}

} // namespace

ProcMonitor::~ProcMonitor()
{
    stop();
}

void ProcMonitor::start(NewProcessCallback callback)
{
    stop();
    m_callback = std::move(callback);
    m_running.store(true);
    m_thread = std::thread(&ProcMonitor::loop, this);
}

void ProcMonitor::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

bool ProcMonitor::suspendProcess(uint32_t pid, bool suspend)
{
    if (pid <= 4 || pid == GetCurrentProcessId()) return false;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) return false;

    LONG st = -1;
    if (suspend) {
        auto fn = reinterpret_cast<NtSuspendProcessFn>(GetProcAddress(ntdll, "NtSuspendProcess"));
        if (fn) st = fn(h);
    } else {
        auto fn = reinterpret_cast<NtResumeProcessFn>(GetProcAddress(ntdll, "NtResumeProcess"));
        if (fn) st = fn(h);
    }
    CloseHandle(h);
    return st == 0;
}

void ProcMonitor::loop()
{
    auto known = snapshotPids();
    const uint32_t selfPid = GetCurrentProcessId();

    while (m_running.load()) {
        Sleep(250);
        if (!m_running.load()) break;

        auto current = snapshotPids();
        for (uint32_t pid : current) {
            if (pid <= 4 || pid == selfPid || known.count(pid) > 0) {
                continue;
            }
            std::wstring path = queryProcessImagePath(pid);
            if (!path.empty() && m_callback) {
                m_callback(pid, path);
            }
        }
        known.swap(current);
    }
}

} // namespace zeropup
