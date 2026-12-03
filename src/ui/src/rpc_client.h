#pragma once

#include "common/minijson.h"

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace zeropup {

class RpcClient
{
public:
    using NotificationCallback = std::function<void(const std::string &eventName, const minijson::Value &params)>;

    RpcClient() = default;
    ~RpcClient();

    void setNotificationCallback(NotificationCallback cb);
    bool connect(const std::wstring &pipeName);
    void disconnect();
    bool isConnected() const { return m_connected.load(); }

    // Perform a JSON-RPC request with timeout (ms). Thread-safe.
    bool call(const std::string &method, const minijson::Value &params, minijson::Value &outResult,
            std::string &outError, int timeoutMs = 4000);

private:
    struct PendingCall {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;
        bool ok = false;
        minijson::Value result;
        std::string error;
    };

    void readerLoop();

    void *m_pipe = nullptr; // HANDLE
    std::atomic<bool> m_connected { false };
    std::atomic<int64_t> m_nextId { 1 };
    std::mutex m_writeMutex;
    std::mutex m_pendingMutex;
    std::unordered_map<int64_t, std::shared_ptr<PendingCall>> m_pending;
    NotificationCallback m_onNotification;
    std::thread m_reader;
};

} // namespace zeropup
