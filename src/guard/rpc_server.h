#pragma once

#include "common/minijson.h"

#include <windows.h>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace zeropup {

struct RpcCallerIdentity {
    DWORD pid = 0;
    DWORD sessionId = 0;
    std::wstring imagePath;
    std::string imageSha256;
    bool isAdmin = false;
    bool isTrustedUi = false;
    bool isTrustedGuard = false;
    bool isTrustedPopupBlocker = false;
};

struct TrustedClientBaseline {
    std::wstring expectedUiPath;
    std::string expectedUiSha256;
    std::wstring expectedGuardPath;
    std::string expectedGuardSha256;
    std::wstring expectedPopupBlockerPath;
    std::string expectedPopupBlockerSha256;
};

class RpcServer
{
public:
    using Handler = std::function<minijson::Value(
            const std::string &method, const minijson::Value &params,
            const RpcCallerIdentity &caller,
            int &outErrorCode, std::string &outErrorMsg)>;

    RpcServer() = default;
    ~RpcServer();

    void setTrustedBaseline(const TrustedClientBaseline &baseline);
    bool start(const std::wstring &pipeName, Handler handler);
    void stop();

    // Broadcast a JSON-RPC notification frame to all connected UI clients.
    void broadcastNotification(const std::string &eventName, const minijson::Value &params);

    bool hasConnectedClients() const;

    // Inspect a connected named-pipe client (must be called after at least 1 byte has been read).
    static RpcCallerIdentity inspectPipeCaller(HANDLE hPipe, const TrustedClientBaseline &baseline);

private:
    struct ClientSession {
        HANDLE pipe = INVALID_HANDLE_VALUE;
        std::mutex writeMutex;
        std::atomic<bool> alive { true };
    };

    void acceptLoop();
    void handleClient(std::shared_ptr<ClientSession> session);

    std::wstring m_pipeName;
    Handler m_handler;
    mutable std::mutex m_baselineMutex;
    TrustedClientBaseline m_baseline;
    std::atomic<bool> m_running { false };
    std::thread m_acceptThread;

    mutable std::mutex m_clientsMutex;
    std::vector<std::shared_ptr<ClientSession>> m_clients;
    std::vector<std::thread> m_clientThreads;
};

} // namespace zeropup
