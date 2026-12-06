#include "rpc_client.h"
#include "common/ipc_protocol.h"

#include <windows.h>

#include <chrono>

namespace zeropup {

RpcClient::~RpcClient()
{
    disconnect();
}

void RpcClient::setNotificationCallback(NotificationCallback cb)
{
    m_onNotification = std::move(cb);
}

bool RpcClient::connect(const std::wstring &pipeName)
{
    if (m_connected.load()) {
        return true;
    }
    disconnect();

    HANDLE hPipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_PIPE_BUSY) {
            if (WaitNamedPipeW(pipeName.c_str(), 1000)) {
                hPipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
            }
        }
    }
    if (hPipe == INVALID_HANDLE_VALUE) {
        return false;
    }

    m_pipe = hPipe;
    m_connected.store(true);
    m_reader = std::thread(&RpcClient::readerLoop, this);
    return true;
}

void RpcClient::disconnect()
{
    m_connected.store(false);
    HANDLE h = static_cast<HANDLE>(m_pipe);
    if (h && h != INVALID_HANDLE_VALUE) {
        CancelIoEx(h, nullptr);
        CloseHandle(h);
        m_pipe = nullptr;
    }
    if (m_reader.joinable()) {
        m_reader.join();
    }

    std::lock_guard<std::mutex> lock(m_pendingMutex);
    for (auto &[_, p] : m_pending) {
        std::lock_guard<std::mutex> pl(p->mtx);
        p->done = true;
        p->ok = false;
        p->error = "Disconnected";
        p->cv.notify_all();
    }
    m_pending.clear();
}

bool RpcClient::call(const std::string &method, const minijson::Value &params,
        minijson::Value &outResult, std::string &outError, int timeoutMs)
{
    if (!m_connected.load() || !m_pipe) {
        outError = "Not connected";
        return false;
    }

    const int64_t id = m_nextId.fetch_add(1);
    auto pending = std::make_shared<PendingCall>();
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pending[id] = pending;
    }

    std::string payload = makeRpcRequest(id, method, params).dump();
    bool wrote = false;
    {
        std::lock_guard<std::mutex> wl(m_writeMutex);
        if (m_connected.load() && m_pipe) {
            wrote = writePipeFrameOverlapped(static_cast<HANDLE>(m_pipe), payload, 3000);
        }
    }
    if (!wrote) {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pending.erase(id);
        m_connected.store(false);
        outError = "Pipe write failed";
        return false;
    }

    std::unique_lock<std::mutex> pl(pending->mtx);
    bool signaled = pending->cv.wait_for(
            pl, std::chrono::milliseconds(timeoutMs), [&]() { return pending->done; });
    if (!signaled) {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pending.erase(id);
        outError = "RPC timeout";
        return false;
    }

    outResult = std::move(pending->result);
    outError = std::move(pending->error);
    return pending->ok;
}

void RpcClient::readerLoop()
{
    std::string raw;
    while (m_connected.load() && m_pipe) {
        if (!readPipeFrameOverlapped(static_cast<HANDLE>(m_pipe), raw, INFINITE)) {
            break;
        }
        minijson::Value msg;
        if (!minijson::parse(raw, msg) || !msg.isObject()) {
            continue;
        }

        // Notification (has "method", no "id")
        if (msg.contains("method") && !msg.contains("id")) {
            if (m_onNotification) {
                m_onNotification(msg.get("method").asString(), msg.get("params"));
            }
            continue;
        }

        // RPC Response
        if (msg.contains("id")) {
            int64_t id = msg.get("id").asInt64(0);
            std::shared_ptr<PendingCall> pending;
            {
                std::lock_guard<std::mutex> lock(m_pendingMutex);
                auto it = m_pending.find(id);
                if (it != m_pending.end()) {
                    pending = it->second;
                    m_pending.erase(it);
                }
            }
            if (pending) {
                std::lock_guard<std::mutex> pl(pending->mtx);
                if (msg.contains("error")) {
                    pending->ok = false;
                    pending->error = msg.get("error").get("message").asString("RPC error");
                } else {
                    pending->ok = true;
                    pending->result = msg.get("result");
                }
                pending->done = true;
                pending->cv.notify_all();
            }
        }
    }

    m_connected.store(false);
    std::lock_guard<std::mutex> lock(m_pendingMutex);
    for (auto &[_, p] : m_pending) {
        std::lock_guard<std::mutex> pl(p->mtx);
        p->done = true;
        p->ok = false;
        p->error = "Connection closed";
        p->cv.notify_all();
    }
    m_pending.clear();
}

} // namespace zeropup
