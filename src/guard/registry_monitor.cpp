#include "guard/registry_monitor.h"
#include "common/logger.h"
#include "common/paths.h"

#include <algorithm>
#include <unordered_set>

namespace zeropup {

namespace {

constexpr DWORD kNotifyFilter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;

bool queryStringVal(HKEY hKey, const wchar_t *name, std::wstring &out)
{
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_SZ && type != REG_EXPAND_SZ) || cb == 0) {
        return false;
    }
    std::wstring buf(cb / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return false;
    }
    buf.resize(cb / sizeof(wchar_t));
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    out = std::move(buf);
    return true;
}

DWORD queryDwordVal(HKEY hKey, const wchar_t *name, DWORD fallback = 0)
{
    DWORD type = 0;
    DWORD cb = sizeof(DWORD);
    DWORD val = fallback;
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS
            && type == REG_DWORD) {
        return val;
    }
    return fallback;
}

std::vector<std::wstring> queryMultiSzVal(HKEY hKey, const wchar_t *name)
{
    std::vector<std::wstring> out;
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS
            || (type != REG_MULTI_SZ && type != REG_SZ) || cb < sizeof(wchar_t)) {
        return out;
    }
    std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb)
            != ERROR_SUCCESS) {
        return out;
    }
    const wchar_t *p = buf.data();
    while (*p != L'\0') {
        std::wstring s(p);
        if (!s.empty()) out.push_back(s);
        p += s.size() + 1;
    }
    return out;
}

std::wstring joinMultiSz(const std::vector<std::wstring> &items)
{
    std::wstring out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out += L"\n";
        out += items[i];
    }
    return out;
}

std::wstring lookupDriverBinaryByService(const std::wstring &svcName)
{
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + svcName;
    HKEY hSvc = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hSvc) != ERROR_SUCCESS) {
        return resolveKernelDriverPath(L"", svcName, 1);
    }
    DWORD t = queryDwordVal(hSvc, L"Type", 1);
    std::wstring img;
    queryStringVal(hSvc, L"ImagePath", img);
    RegCloseKey(hSvc);
    return resolveKernelDriverPath(img, svcName, t);
}

static constexpr const wchar_t *kWatchedClassGuids[] = {
    L"{4d36e967-e325-11ce-bfc1-08002be10318}",
    L"{71a27cdd-812a-11d0-bec7-08002be2092f}",
    L"{4d36e96b-e325-11ce-bfc1-08002be10318}",
    L"{4d36e96f-e325-11ce-bfc1-08002be10318}",
    L"{4d36e972-e325-11ce-bfc1-08002be10318}",
    L"{36fc9e60-c465-11cf-8056-444553540000}",
};

} // namespace

RegistryMonitor::~RegistryMonitor()
{
    stop();
}

void RegistryMonitor::start(ChangeCallback callback)
{
    stop();
    m_callback = std::move(callback);
    m_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    m_running.store(true);

    m_threads.emplace_back(&RegistryMonitor::watchServicesThread, this);
    m_threads.emplace_back(&RegistryMonitor::watchClassFiltersThread, this);
    m_threads.emplace_back(&RegistryMonitor::watchSingleKeyThread, this, HKEY_LOCAL_MACHINE,
            std::wstring(L"HKLM"),
            std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"), false);
    m_threads.emplace_back(&RegistryMonitor::watchSingleKeyThread, this, HKEY_LOCAL_MACHINE,
            std::wstring(L"HKLM"),
            std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"), false);
    m_threads.emplace_back(&RegistryMonitor::watchSingleKeyThread, this, HKEY_LOCAL_MACHINE,
            std::wstring(L"HKLM"),
            std::wstring(L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows"), false);
    m_threads.emplace_back(&RegistryMonitor::watchSingleKeyThread, this, HKEY_LOCAL_MACHINE,
            std::wstring(L"HKLM"),
            std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls"), false);

    // v1.1.4 AMSI Providers real-time anti-tamper & burst-write watchers
    m_threads.emplace_back(&RegistryMonitor::watchAmsiProvidersThread, this,
            std::wstring(L"SOFTWARE\\Microsoft\\AMSI\\Providers"));
    m_threads.emplace_back(&RegistryMonitor::watchAmsiProvidersThread, this,
            std::wstring(L"SOFTWARE\\WOW6432Node\\Microsoft\\AMSI\\Providers"));

    // v1.1.4 Per-user WSH AmsiEnable & http/https UserChoice real-time watchers (Session-0 safe via HKEY_USERS)
    {
        DWORD idx = 0;
        wchar_t sidBuf[256];
        while (true) {
            DWORD sidLen = 256;
            if (RegEnumKeyExW(HKEY_USERS, idx++, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr)
                    != ERROR_SUCCESS) {
                break;
            }
            std::wstring sid(sidBuf, sidLen);
            std::wstring low = toLowerWide(sid);
            if (!low.starts_with(L"s-1-5-21-") || low.ends_with(L"_classes")) continue;

            m_threads.emplace_back(&RegistryMonitor::watchAmsiWshThread, this, HKEY_USERS,
                    std::wstring(L"HKU"), sid + L"\\Software\\Microsoft\\Windows Script\\Settings");
            m_threads.emplace_back(&RegistryMonitor::watchUserChoiceThread, this, HKEY_USERS,
                    std::wstring(L"HKU"),
                    sid + L"\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice",
                    std::wstring(L"http"));
            m_threads.emplace_back(&RegistryMonitor::watchUserChoiceThread, this, HKEY_USERS,
                    std::wstring(L"HKU"),
                    sid + L"\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice",
                    std::wstring(L"https"));
        }
    }

    logInfo("RegistryMonitor", "Started real-time critical registry, AMSI, UserChoice & driver hijack monitoring");
}

void RegistryMonitor::startSandboxKeyForTest(
        HKEY root, const std::wstring &rootLabel, const std::wstring &subKey, ChangeCallback callback)
{
    stop();
    m_callback = std::move(callback);
    m_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    m_running.store(true);
    m_threads.emplace_back(
            &RegistryMonitor::watchSingleKeyThread, this, root, rootLabel, subKey, true);
}

void RegistryMonitor::stop()
{
    m_running.store(false);
    if (m_stopEvent) {
        SetEvent(m_stopEvent);
    }
    for (auto &t : m_threads) {
        if (t.joinable()) t.join();
    }
    m_threads.clear();
    if (m_stopEvent) {
        CloseHandle(m_stopEvent);
        m_stopEvent = nullptr;
    }
}

bool RegistryMonitor::waitDebounced(HKEY hKey, HANDLE hChangeEvent, bool watchSubtree)
{
    // Re-arm BEFORE debouncing/diffing so no burst modifications are missed during the diff window!
    if (RegNotifyChangeKeyValue(hKey, watchSubtree ? TRUE : FALSE, kNotifyFilter, hChangeEvent, TRUE)
            != ERROR_SUCCESS) {
        return false;
    }

    HANDLE handles[2] = { m_stopEvent, hChangeEvent };
    DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
    if (waitRes != WAIT_OBJECT_0 + 1 || !m_running.load()) {
        return false;
    }

    // Coalesce rapid write bursts (500ms quiet window, max 1500ms cap)
    const ULONGLONG maxDeadline = GetTickCount64() + 1500ULL;
    while (m_running.load()) {
        ResetEvent(hChangeEvent);
        if (RegNotifyChangeKeyValue(hKey, watchSubtree ? TRUE : FALSE, kNotifyFilter, hChangeEvent, TRUE)
                != ERROR_SUCCESS) {
            break;
        }
        ULONGLONG now = GetTickCount64();
        if (now >= maxDeadline) break;
        DWORD slice = static_cast<DWORD>(std::min<ULONGLONG>(500ULL, maxDeadline - now));
        DWORD wr = WaitForMultipleObjects(2, handles, FALSE, slice);
        if (wr == WAIT_OBJECT_0) {
            return false; // stop signaled
        }
        if (wr == WAIT_TIMEOUT) {
            break; // burst settled!
        }
    }
    return m_running.load();
}

std::unordered_map<std::wstring, RegistryMonitor::ServiceSnap> RegistryMonitor::snapshotServices() const
{
    std::unordered_map<std::wstring, ServiceSnap> snap;
    HKEY hServices = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hServices)
            != ERROR_SUCCESS) {
        return snap;
    }
    DWORD idx = 0;
    wchar_t nameBuf[256];
    while (true) {
        DWORD nameLen = 256;
        if (RegEnumKeyExW(hServices, idx++, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) {
            break;
        }
        std::wstring name(nameBuf, nameLen);
        HKEY hSvc = nullptr;
        if (RegOpenKeyExW(hServices, name.c_str(), 0, KEY_READ, &hSvc) != ERROR_SUCCESS) {
            continue;
        }
        ServiceSnap s;
        s.type = queryDwordVal(hSvc, L"Type", 0);
        s.start = queryDwordVal(hSvc, L"Start", 3);
        queryStringVal(hSvc, L"ImagePath", s.imagePath);

        HKEY hParams = nullptr;
        if (RegOpenKeyExW(hSvc, L"Parameters", 0, KEY_READ, &hParams) == ERROR_SUCCESS) {
            queryStringVal(hParams, L"ServiceDll", s.serviceDll);
            RegCloseKey(hParams);
        }
        RegCloseKey(hSvc);
        snap[toLowerWide(name)] = std::move(s);
    }
    RegCloseKey(hServices);
    return snap;
}

std::unordered_map<std::wstring, std::vector<std::wstring>> RegistryMonitor::snapshotClassFilters() const
{
    std::unordered_map<std::wstring, std::vector<std::wstring>> snap;
    for (const wchar_t *guid : kWatchedClassGuids) {
        std::wstring sub = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + guid;
        HKEY hCls = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hCls) != ERROR_SUCCESS) {
            continue;
        }
        for (const wchar_t *v : { L"UpperFilters", L"LowerFilters" }) {
            std::wstring key = std::wstring(guid) + L"|" + v;
            snap[key] = queryMultiSzVal(hCls, v);
        }
        RegCloseKey(hCls);
    }
    return snap;
}

std::unordered_map<std::wstring, std::wstring> RegistryMonitor::snapshotKeyValues(
        HKEY root, const std::wstring &subKey) const
{
    std::unordered_map<std::wstring, std::wstring> vals;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return vals;
    }
    DWORD idx = 0;
    wchar_t vName[256];
    BYTE data[2048];
    while (true) {
        DWORD vLen = 256;
        DWORD dLen = sizeof(data);
        DWORD type = 0;
        LONG rc = RegEnumValueW(hKey, idx++, vName, &vLen, nullptr, &type, data, &dLen);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        std::wstring name(vName, vLen);
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            std::wstring val(reinterpret_cast<const wchar_t *>(data), dLen / sizeof(wchar_t));
            while (!val.empty() && val.back() == L'\0') val.pop_back();
            vals[name] = std::move(val);
        } else if (type == REG_DWORD && dLen == sizeof(DWORD)) {
            DWORD dw = *reinterpret_cast<const DWORD *>(data);
            vals[name] = std::to_wstring(dw);
        }
    }
    RegCloseKey(hKey);
    return vals;
}

void RegistryMonitor::watchServicesThread()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0,
                KEY_NOTIFY | KEY_READ, &hKey)
            != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    auto baseline = snapshotServices();

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, true)) break;

        auto current = snapshotServices();
        for (const auto &[svcLower, cur] : current) {
            auto it = baseline.find(svcLower);
            const bool isNew = (it == baseline.end());
            const bool imgChanged = !isNew && (toLowerWide(cur.imagePath) != toLowerWide(it->second.imagePath));
            const bool dllChanged = !isNew && (toLowerWide(cur.serviceDll) != toLowerWide(it->second.serviceDll));

            if ((isNew && (!cur.imagePath.empty() || !cur.serviceDll.empty())) || imgChanged) {
                const bool isDriver = (cur.type == 1 || cur.type == 2);
                ScanTarget t;
                t.kind = isDriver ? TargetKind::KernelDriver : TargetKind::WindowsService;
                t.displayName = wideToUtf8(svcLower);
                t.commandLine = cur.imagePath;
                t.filePath = isDriver ? resolveKernelDriverPath(cur.imagePath, svcLower, cur.type)
                                      : normalizeNtDevicePath(extractExecutableFromCommandLine(cur.imagePath));
                t.extraLocation = svcLower;
                t.extraValueName = L"ImagePath";
                t.baselineValue = isNew ? L"" : it->second.imagePath;
                t.serviceType = cur.type;
                if (m_callback) m_callback(t);
            }

            if ((isNew && !cur.serviceDll.empty()) || dllChanged) {
                if (!cur.serviceDll.empty()) {
                    ScanTarget t;
                    t.kind = TargetKind::ServiceDllHijack;
                    t.displayName = wideToUtf8(svcLower) + " (ServiceDll)";
                    t.commandLine = cur.serviceDll;
                    t.filePath = normalizeNtDevicePath(cur.serviceDll);
                    t.extraLocation = svcLower;
                    t.extraValueName = L"ServiceDll";
                    t.baselineValue = isNew ? L"" : it->second.serviceDll;
                    t.serviceType = cur.type;
                    if (m_callback) m_callback(t);
                }
            }
        }
        baseline = std::move(current);
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

void RegistryMonitor::watchClassFiltersThread()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Class", 0,
                KEY_NOTIFY | KEY_READ, &hKey)
            != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    auto baseline = snapshotClassFilters();

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, true)) break;

        auto current = snapshotClassFilters();
        for (const auto &[k, curList] : current) {
            const auto &oldList = baseline[k];
            std::unordered_set<std::wstring> oldSet;
            for (const auto &item : oldList) oldSet.insert(toLowerWide(item));

            size_t sep = k.find(L'|');
            if (sep == std::wstring::npos) continue;
            std::wstring guid = k.substr(0, sep);
            std::wstring valName = k.substr(sep + 1);

            for (const auto &flt : curList) {
                if (!oldSet.contains(toLowerWide(flt))) {
                    ScanTarget t;
                    t.kind = TargetKind::ClassFilterHijack;
                    t.displayName = wideToUtf8(flt) + " (" + wideToUtf8(valName) + ")";
                    t.commandLine = flt;
                    t.filePath = lookupDriverBinaryByService(flt);
                    t.extraLocation = L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class\\" + guid;
                    t.extraValueName = valName;
                    t.extraMeta = flt;
                    t.baselineValue = joinMultiSz(oldList);
                    if (m_callback) m_callback(t);
                }
            }
        }
        baseline = std::move(current);
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

void RegistryMonitor::watchSingleKeyThread(
        HKEY root, std::wstring rootLabel, std::wstring subKey, bool isSandbox)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_NOTIFY | KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    auto baseline = snapshotKeyValues(root, subKey);

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, false)) break;

        auto current = snapshotKeyValues(root, subKey);
        for (const auto &[vName, curVal] : current) {
            auto it = baseline.find(vName);
            const std::wstring oldVal = (it != baseline.end()) ? it->second : L"";
            if (curVal == oldVal) continue;

            std::wstring vLow = toLowerWide(vName);
            std::wstring subLow = toLowerWide(subKey);
            if (!isSandbox) {
                if (subLow.find(L"\\winlogon") != std::wstring::npos
                        && vLow != L"shell" && vLow != L"userinit") {
                    continue;
                }
                if (subLow.ends_with(L"\\windows") && vLow != L"appinit_dlls") {
                    continue;
                }
            }

            ScanTarget t;
            t.kind = TargetKind::RegistryHijack;
            t.displayName = wideToUtf8(vName);
            t.commandLine = curVal;
            t.filePath = normalizeNtDevicePath(extractExecutableFromCommandLine(curVal));
            t.extraLocation = rootLabel + L"\\" + subKey;
            t.extraValueName = vName;
            t.baselineValue = oldVal;
            if (m_callback) m_callback(t);
        }
        baseline = std::move(current);
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

bool RegistryMonitor::recordBurstEvent(
        std::vector<uint64_t> &timestampsMs, uint64_t nowMs, uint64_t windowMs, size_t threshold)
{
    timestampsMs.erase(
            std::remove_if(timestampsMs.begin(), timestampsMs.end(),
                    [&](uint64_t t) { return nowMs >= t && (nowMs - t) > windowMs; }),
            timestampsMs.end());
    timestampsMs.push_back(nowMs);
    return timestampsMs.size() >= threshold;
}

void RegistryMonitor::watchAmsiProvidersThread(std::wstring subKey)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0, KEY_NOTIFY | KEY_READ, &hKey)
            != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    auto snapSubkeys = [&]() {
        std::unordered_set<std::wstring> keys;
        DWORD idx = 0;
        wchar_t buf[128];
        while (true) {
            DWORD len = 128;
            if (RegEnumKeyExW(hKey, idx++, buf, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }
            keys.insert(std::wstring(buf, len));
        }
        return keys;
    };

    auto baseline = snapSubkeys();
    std::vector<uint64_t> burstWindow;

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, true)) break;

        const uint64_t nowMs = GetTickCount64();
        const bool isBurst = recordBurstEvent(burstWindow, nowMs, 10000ULL, 3);
        auto current = snapSubkeys();

        if (isBurst) {
            ScanTarget bt;
            bt.kind = TargetKind::AmsiTamper;
            bt.displayName = "AMSI Providers Burst Tamper";
            bt.commandLine = std::to_wstring(burstWindow.size()) + L" modifications within 10s";
            bt.extraLocation = L"HKLM\\" + subKey;
            bt.extraValueName = L"Providers";
            bt.extraMeta = L"amsi_burst_tamper";
            if (m_callback) m_callback(bt);
        }

        // Check newly registered AMSI Providers
        for (const auto &clsid : current) {
            if (baseline.contains(clsid)) continue;
            std::wstring dllRaw;
            HKEY hInproc = nullptr;
            std::wstring cp = L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32";
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cp.c_str(), 0, KEY_READ, &hInproc) == ERROR_SUCCESS) {
                queryStringVal(hInproc, L"", dllRaw);
                RegCloseKey(hInproc);
            }
            ScanTarget t;
            t.kind = TargetKind::AmsiTamper;
            t.displayName = "AMSI Provider " + wideToUtf8(clsid);
            t.commandLine = dllRaw;
            t.filePath = dllRaw.empty() ? L"" : normalizeNtDevicePath(extractExecutableFromCommandLine(dllRaw));
            t.extraLocation = L"HKLM\\" + subKey + L"\\" + clsid;
            t.extraValueName = L"InprocServer32";
            t.extraMeta = clsid;
            if (m_callback) m_callback(t);
        }

        // Check deleted AMSI Providers (e.g. Defender AMSI blinding attempt)
        for (const auto &oldClsid : baseline) {
            if (current.contains(oldClsid)) continue;
            ScanTarget t;
            t.kind = TargetKind::AmsiTamper;
            t.displayName = "AMSI Provider Removed: " + wideToUtf8(oldClsid);
            t.commandLine = L"Provider subkey deleted: " + oldClsid;
            t.extraLocation = L"HKLM\\" + subKey + L"\\" + oldClsid;
            t.extraValueName = L"Providers";
            t.extraMeta = L"amsi_burst_tamper";
            if (m_callback) m_callback(t);
        }

        baseline = std::move(current);
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

void RegistryMonitor::watchAmsiWshThread(HKEY root, std::wstring rootLabel, std::wstring subKey)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_NOTIFY | KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    std::vector<uint64_t> burstWindow;
    uint64_t lastRollbackMs = 0;

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, false)) break;

        const uint64_t nowMs = GetTickCount64();
        DWORD val = queryDwordVal(hKey, L"AmsiEnable", 1);
        // Ignore the single echo notification caused by our own auto-rollback write
        if (val == 1 && lastRollbackMs != 0 && (nowMs - lastRollbackMs) < 1500ULL) {
            continue;
        }
        const bool isBurst = recordBurstEvent(burstWindow, nowMs, 10000ULL, 3);
        if (isBurst) {
            ScanTarget bt;
            bt.kind = TargetKind::AmsiTamper;
            bt.displayName = "WSH AMSI Burst Tamper";
            bt.commandLine = std::to_wstring(burstWindow.size()) + L" modifications within 10s (AmsiEnable="
                    + std::to_wstring(val) + L")";
            bt.extraLocation = rootLabel + L"\\" + subKey;
            bt.extraValueName = L"AmsiEnable";
            bt.extraMeta = L"amsi_burst_tamper";
            if (m_callback) m_callback(bt);
        }

        if (val == 0) {
            // Cooldown-guarded safe rollback (5s cooldown prevents spin-loop against hostile writers)
            if (nowMs - lastRollbackMs >= 5000ULL) {
                HKEY hWrite = nullptr;
                if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE, &hWrite) == ERROR_SUCCESS) {
                    DWORD one = 1;
                    if (RegSetValueExW(hWrite, L"AmsiEnable", 0, REG_DWORD,
                                reinterpret_cast<const BYTE *>(&one), sizeof(one))
                            == ERROR_SUCCESS) {
                        lastRollbackMs = nowMs;
                        logWarn("RegistryMonitor", "Auto-rolled back hostile AmsiEnable=0 to 1 at "
                                        + wideToUtf8(rootLabel + L"\\" + subKey));
                    }
                    RegCloseKey(hWrite);
                }
            }
            ScanTarget t;
            t.kind = TargetKind::AmsiTamper;
            t.displayName = "WSH AmsiEnable=0 (AMSI Disabled)";
            t.commandLine = L"0";
            t.extraLocation = rootLabel + L"\\" + subKey;
            t.extraValueName = L"AmsiEnable";
            t.extraMeta = L"amsi_disabled";
            t.baselineValue = L"1";
            if (m_callback) m_callback(t);
        }
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

void RegistryMonitor::watchUserChoiceThread(
        HKEY root, std::wstring rootLabel, std::wstring subKey, std::wstring assocLabel)
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_NOTIFY | KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        RegCloseKey(hKey);
        return;
    }

    std::wstring baselineProgId;
    queryStringVal(hKey, L"ProgId", baselineProgId);

    while (m_running.load()) {
        ResetEvent(hEvt);
        if (!waitDebounced(hKey, hEvt, false)) break;

        std::wstring curProgId;
        queryStringVal(hKey, L"ProgId", curProgId);
        if (!curProgId.empty() && toLowerWide(curProgId) != toLowerWide(baselineProgId)) {
            ScanTarget t;
            t.kind = TargetKind::UserChoiceHijack;
            t.displayName = "UserChoice (" + wideToUtf8(assocLabel) + ")";
            t.commandLine = curProgId;
            t.extraLocation = rootLabel + L"\\" + subKey;
            t.extraValueName = L"ProgId";
            t.extraMeta = assocLabel;
            t.baselineValue = baselineProgId;
            if (m_callback) m_callback(t);
            baselineProgId = curProgId;
        }
    }

    CloseHandle(hEvt);
    RegCloseKey(hKey);
}

} // namespace zeropup
