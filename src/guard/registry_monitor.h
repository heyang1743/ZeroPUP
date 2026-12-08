#pragma once

#include "core/types.h"

#include <windows.h>

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace zeropup {

// Real-time critical registry & driver hijack monitor using persistent KEY_NOTIFY handles,
// REG_NOTIFY_THREAD_AGNOSTIC, re-arm-before-diff semantics, and 500ms burst coalescing debounce.
class RegistryMonitor
{
public:
    using ChangeCallback = std::function<void(const ScanTarget &changedTarget)>;

    RegistryMonitor() = default;
    ~RegistryMonitor();

    // Starts production monitoring of Services, Control\Class, Winlogon, AppInit_DLLs (64/32),
    // AppCertDlls, AMSI Providers/WSH AmsiEnable (with 10s burst detection), and UserChoice http/https.
    void start(ChangeCallback callback);

    // Starts isolated sandbox monitoring on a single test key (for unit tests without touching HKLM).
    void startSandboxKeyForTest(
            HKEY root, const std::wstring &rootLabel, const std::wstring &subKey, ChangeCallback callback);

    void stop();
    bool isRunning() const { return m_running.load(); }

    // Pure sliding-window burst detector (exposed for deterministic unit testing).
    // Returns true if >= threshold events occur within windowMs ending at nowMs.
    static bool recordBurstEvent(std::vector<uint64_t> &timestampsMs, uint64_t nowMs,
            uint64_t windowMs = 10000ULL, size_t threshold = 3);

    // v1.1.7 Per-category UserChoice change coalescing (prevents alert storms when a PUP hijacks 6+ image exts at once).
    struct AssocChangeItem {
        std::wstring assocLabel;
        std::string category;
        std::wstring oldProgId;
        std::wstring newProgId;
        std::wstring location;
    };
    static std::vector<ScanTarget> coalesceAssocChanges(
            const std::vector<AssocChangeItem> &changes, const std::wstring &sid);

private:
    struct ServiceSnap {
        std::wstring imagePath;
        std::wstring serviceDll;
        DWORD type = 0;
        DWORD start = 0;
    };

    void watchServicesThread();
    void watchClassFiltersThread();
    void watchSingleKeyThread(HKEY root, std::wstring rootLabel, std::wstring subKey, bool isSandbox);
    void watchAmsiProvidersThread(std::wstring subKey);
    void watchAmsiWshThread(HKEY root, std::wstring rootLabel, std::wstring subKey);
    void watchUserChoiceSubtreeThread(HKEY root, std::wstring rootLabel, std::wstring sid, bool urlProtocols);
    void watchDesktopShellUserThread(HKEY root, std::wstring rootLabel, std::wstring sid);
    void watchDesktopNamespaceMachineThread();

    bool waitDebounced(HKEY hKey, HANDLE hChangeEvent, bool watchSubtree);

    std::unordered_map<std::wstring, ServiceSnap> snapshotServices() const;
    std::unordered_map<std::wstring, std::vector<std::wstring>> snapshotClassFilters() const;
    std::unordered_map<std::wstring, std::wstring> snapshotKeyValues(HKEY root, const std::wstring &subKey) const;

    ChangeCallback m_callback;
    std::atomic<bool> m_running { false };
    HANDLE m_stopEvent = nullptr;
    std::vector<std::thread> m_threads;
};

} // namespace zeropup
