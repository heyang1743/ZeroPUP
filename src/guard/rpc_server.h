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

class RpcServer
{
public:
    using Handler = std::function<minijson::Value(
            const std::string &method, const minijson::Value &params, bool callerIsAdmin,
            int &outErrorCode, std::string &outErrorMsg)>;

    RpcServer() = default;
    ~RpcServer();

    bool start(const std::wstring &pipeName, Handler handler);
    void stop();

    // Broadcast a JSON-RPC notification frame to all connected UI clients.
    void broadcastNotification(const std::string &eventName, const minijson::Value &params);

    bool hasConnectedClients() const;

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
    std::atomic<bool> m_running { false };
    std::thread m_acceptThread;

    mutable std::mutex m_clientsMutex;
    std::vector<std::shared_ptr<ClientSession>> m_clients;
    std::vector<std::thread> m_clientThreads;
};

} // namespace zeropup
