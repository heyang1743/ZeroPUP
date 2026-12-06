#include "guard/rpc_server.h"
#include "common/ipc_protocol.h"
#include "common/logger.h"

#include <sddl.h>

#include <algorithm>

namespace zeropup {

namespace {

HANDLE createSecurePipeInstance(const std::wstring &pipeName)
{
    SECURITY_ATTRIBUTES sa {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;

    // Allow LocalSystem (SY), Administrators (BA), and local Interactive Users (IU);
    // PIPE_REJECT_REMOTE_CLIENTS prevents any SMB/network client access.
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }

    HANDLE hPipe = CreateNamedPipeW(
            pipeName.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            sd ? &sa : nullptr);

    if (sd) {
        LocalFree(sd);
    }
    return hPipe;
}

// Kernel-verified check whether the connected named-pipe client holds Administrator or SYSTEM token.
bool checkPipeClientIsAdmin(HANDLE hPipe)
{
    if (!ImpersonateNamedPipeClient(hPipe)) {
        return false;
    }

    bool isAdmin = false;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
        BOOL member = FALSE;
        if (CheckTokenMembership(nullptr, adminSid, &member) && member) {
            isAdmin = true;
        }
        FreeSid(adminSid);
    }
    if (!isAdmin) {
        PSID sysSid = nullptr;
        if (AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                    0, 0, 0, 0, 0, 0, 0, &sysSid)) {
            BOOL member = FALSE;
            if (CheckTokenMembership(nullptr, sysSid, &member) && member) {
                isAdmin = true;
            }
            FreeSid(sysSid);
        }
    }

    RevertToSelf();
    return isAdmin;
}

} // namespace

RpcServer::~RpcServer()
{
    stop();
}

bool RpcServer::start(const std::wstring &pipeName, Handler handler)
{
    stop();
    m_pipeName = pipeName;
    m_handler = std::move(handler);
    m_running.store(true);
    m_acceptThread = std::thread(&RpcServer::acceptLoop, this);
    return true;
}

void RpcServer::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }

    HANDLE hWake = CreateFileW(m_pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, 0, nullptr);
    if (hWake != INVALID_HANDLE_VALUE) {
        CloseHandle(hWake);
    }

    if (m_acceptThread.joinable()) {
        m_acceptThread.join();
    }

    {
        std::lock_guard<std::mutex> lock(m_clientsMutex);
        for (auto &c : m_clients) {
            c->alive.store(false);
            if (c->pipe != INVALID_HANDLE_VALUE) {
                CancelIoEx(c->pipe, nullptr);
                DisconnectNamedPipe(c->pipe);
                CloseHandle(c->pipe);
                c->pipe = INVALID_HANDLE_VALUE;
            }
        }
        m_clients.clear();
    }

    for (auto &t : m_clientThreads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_clientThreads.clear();
}

bool RpcServer::hasConnectedClients() const
{
    std::lock_guard<std::mutex> lock(m_clientsMutex);
    for (const auto &c : m_clients) {
        if (c->alive.load()) return true;
    }
    return false;
}

void RpcServer::broadcastNotification(const std::string &eventName, const minijson::Value &params)
{
    std::string payload = makeRpcNotification(eventName, params).dump();
    std::vector<std::shared_ptr<ClientSession>> snapshot;
    {
        std::lock_guard<std::mutex> lock(m_clientsMutex);
        snapshot = m_clients;
    }
    for (auto &c : snapshot) {
        if (!c->alive.load()) continue;
        std::lock_guard<std::mutex> wl(c->writeMutex);
        if (c->pipe != INVALID_HANDLE_VALUE) {
            if (!writePipeFrameOverlapped(c->pipe, payload, 2000)) {
                c->alive.store(false);
            }
        }
    }
}

void RpcServer::acceptLoop()
{
    logInfo("RpcServer", "Listening on named pipe (full-duplex OVERLAPPED)");
    HANDLE hConnEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    while (m_running.load()) {
        HANDLE hPipe = createSecurePipeInstance(m_pipeName);
        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(200);
            continue;
        }

        BOOL connected = FALSE;
        if (hConnEv) {
            ResetEvent(hConnEv);
            OVERLAPPED ov {};
            ov.hEvent = hConnEv;
            BOOL rc = ConnectNamedPipe(hPipe, &ov);
            if (rc) {
                connected = TRUE;
            } else {
                DWORD err = GetLastError();
                if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                } else if (err == ERROR_IO_PENDING) {
                    while (m_running.load()) {
                        DWORD wr = WaitForSingleObject(hConnEv, 200);
                        if (wr == WAIT_OBJECT_0) {
                            DWORD dummy = 0;
                            connected = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
                            break;
                        }
                    }
                    if (!m_running.load() && !connected) {
                        CancelIoEx(hPipe, &ov);
                        DWORD dummy = 0;
                        GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
                    }
                }
            }
        }
        if (!m_running.load()) {
            CloseHandle(hPipe);
            break;
        }
        if (!connected) {
            CloseHandle(hPipe);
            continue;
        }

        auto session = std::make_shared<ClientSession>();
        session->pipe = hPipe;
        {
            std::lock_guard<std::mutex> lock(m_clientsMutex);
            m_clients.push_back(session);
            m_clientThreads.emplace_back(&RpcServer::handleClient, this, session);
        }
    }
    if (hConnEv) {
        CloseHandle(hConnEv);
    }
}

void RpcServer::handleClient(std::shared_ptr<ClientSession> session)
{
    std::string raw;
    bool checkedAdmin = false;
    bool callerIsAdmin = false;

    while (m_running.load() && session->alive.load()) {
        if (!readPipeFrameOverlapped(session->pipe, raw, INFINITE)) {
            break;
        }
        if (!checkedAdmin) {
            callerIsAdmin = checkPipeClientIsAdmin(session->pipe);
            checkedAdmin = true;
        }

        minijson::Value req;
        if (!minijson::parse(raw, req) || !req.isObject()) {
            continue;
        }
        const int64_t id = req.get("id").asInt64(0);
        const std::string method = req.get("method").asString();
        const minijson::Value &params = req.get("params");

        int errCode = 0;
        std::string errMsg;
        minijson::Value res = minijson::Value::object();
        if (m_handler) {
            res = m_handler(method, params, callerIsAdmin, errCode, errMsg);
        } else {
            errCode = -32601;
            errMsg = "No handler registered";
        }

        minijson::Value reply = (errCode != 0)
                ? makeRpcError(id, errCode, errMsg)
                : makeRpcResponse(id, std::move(res));

        std::lock_guard<std::mutex> wl(session->writeMutex);
        if (!writePipeFrameOverlapped(session->pipe, reply.dump(), 3000)) {
            break;
        }
    }

    session->alive.store(false);
    {
        std::lock_guard<std::mutex> wl(session->writeMutex);
        if (session->pipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(session->pipe);
            CloseHandle(session->pipe);
            session->pipe = INVALID_HANDLE_VALUE;
        }
    }
    {
        std::lock_guard<std::mutex> lock(m_clientsMutex);
        m_clients.erase(std::remove(m_clients.begin(), m_clients.end(), session), m_clients.end());
    }
}

} // namespace zeropup
