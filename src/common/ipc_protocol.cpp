#include "common/ipc_protocol.h"

#include <cstring>
#include <vector>

namespace zeropup {

namespace {

struct ScopedEvent {
    HANDLE h = nullptr;
    ScopedEvent() : h(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ScopedEvent() { if (h) CloseHandle(h); }
    ScopedEvent(const ScopedEvent &) = delete;
    ScopedEvent &operator=(const ScopedEvent &) = delete;
};

bool writeAll(HANDLE h, const void *buf, DWORD len)
{
    const auto *ptr = static_cast<const uint8_t *>(buf);
    DWORD total = 0;
    while (total < len) {
        DWORD written = 0;
        if (!WriteFile(h, ptr + total, len - total, &written, nullptr) || written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

bool readAll(HANDLE h, void *buf, DWORD len)
{
    auto *ptr = static_cast<uint8_t *>(buf);
    DWORD total = 0;
    while (total < len) {
        DWORD got = 0;
        if (!ReadFile(h, ptr + total, len - total, &got, nullptr) || got == 0) {
            return false;
        }
        total += got;
    }
    return true;
}

bool writeAllOverlapped(HANDLE h, const void *buf, DWORD len, DWORD timeoutMs)
{
    ScopedEvent ev;
    if (!ev.h) return false;
    const auto *ptr = static_cast<const uint8_t *>(buf);
    DWORD total = 0;
    const ULONGLONG deadline = (timeoutMs == INFINITE) ? 0ULL : (GetTickCount64() + timeoutMs);

    while (total < len) {
        ResetEvent(ev.h);
        OVERLAPPED ov {};
        ov.hEvent = ev.h;

        DWORD written = 0;
        BOOL ok = WriteFile(h, ptr + total, len - total, &written, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                return false;
            }
            DWORD waitMs = INFINITE;
            if (timeoutMs != INFINITE) {
                ULONGLONG now = GetTickCount64();
                waitMs = (now >= deadline) ? 0 : static_cast<DWORD>(deadline - now);
            }
            DWORD wr = WaitForSingleObject(ev.h, waitMs);
            if (wr != WAIT_OBJECT_0) {
                CancelIoEx(h, &ov);
                DWORD dummy = 0;
                GetOverlappedResult(h, &ov, &dummy, TRUE);
                return false;
            }
            if (!GetOverlappedResult(h, &ov, &written, FALSE)) {
                return false;
            }
        }
        if (written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

bool readAllOverlapped(HANDLE h, void *buf, DWORD len, DWORD timeoutMs)
{
    ScopedEvent ev;
    if (!ev.h) return false;
    auto *ptr = static_cast<uint8_t *>(buf);
    DWORD total = 0;
    const ULONGLONG deadline = (timeoutMs == INFINITE) ? 0ULL : (GetTickCount64() + timeoutMs);

    while (total < len) {
        ResetEvent(ev.h);
        OVERLAPPED ov {};
        ov.hEvent = ev.h;

        DWORD got = 0;
        BOOL ok = ReadFile(h, ptr + total, len - total, &got, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                return false;
            }
            DWORD waitMs = INFINITE;
            if (timeoutMs != INFINITE) {
                ULONGLONG now = GetTickCount64();
                waitMs = (now >= deadline) ? 0 : static_cast<DWORD>(deadline - now);
            }
            DWORD wr = WaitForSingleObject(ev.h, waitMs);
            if (wr != WAIT_OBJECT_0) {
                CancelIoEx(h, &ov);
                DWORD dummy = 0;
                GetOverlappedResult(h, &ov, &dummy, TRUE);
                return false;
            }
            if (!GetOverlappedResult(h, &ov, &got, FALSE)) {
                return false;
            }
        }
        if (got == 0) {
            return false;
        }
        total += got;
    }
    return true;
}

} // namespace

bool writePipeFrame(HANDLE hPipe, const std::string &payload)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == nullptr) {
        return false;
    }
    if (payload.size() > kMaxIpcFrameBytes) {
        return false;
    }
    uint32_t len = static_cast<uint32_t>(payload.size());
    if (!writeAll(hPipe, &len, sizeof(len))) {
        return false;
    }
    if (len > 0 && !writeAll(hPipe, payload.data(), len)) {
        return false;
    }
    return true;
}

bool readPipeFrame(HANDLE hPipe, std::string &outPayload)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == nullptr) {
        return false;
    }
    uint32_t len = 0;
    if (!readAll(hPipe, &len, sizeof(len))) {
        return false;
    }
    if (len > kMaxIpcFrameBytes) {
        return false;
    }
    outPayload.resize(len);
    if (len > 0 && !readAll(hPipe, outPayload.data(), len)) {
        outPayload.clear();
        return false;
    }
    return true;
}

bool writePipeFrameOverlapped(HANDLE hPipe, const std::string &payload, DWORD timeoutMs)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == nullptr) {
        return false;
    }
    if (payload.size() > kMaxIpcFrameBytes) {
        return false;
    }
    const uint32_t len = static_cast<uint32_t>(payload.size());
    std::vector<uint8_t> frame(sizeof(len) + len);
    std::memcpy(frame.data(), &len, sizeof(len));
    if (len > 0) {
        std::memcpy(frame.data() + sizeof(len), payload.data(), len);
    }
    return writeAllOverlapped(hPipe, frame.data(), static_cast<DWORD>(frame.size()), timeoutMs);
}

bool readPipeFrameOverlapped(HANDLE hPipe, std::string &outPayload, DWORD timeoutMs)
{
    if (hPipe == INVALID_HANDLE_VALUE || hPipe == nullptr) {
        return false;
    }
    uint32_t len = 0;
    if (!readAllOverlapped(hPipe, &len, sizeof(len), timeoutMs)) {
        return false;
    }
    if (len > kMaxIpcFrameBytes) {
        return false;
    }
    outPayload.resize(len);
    if (len > 0 && !readAllOverlapped(hPipe, outPayload.data(), len, timeoutMs)) {
        outPayload.clear();
        return false;
    }
    return true;
}

minijson::Value makeRpcRequest(int64_t id, const std::string &method, minijson::Value params)
{
    minijson::Value v = minijson::Value::object();
    v.set("jsonrpc", "2.0");
    v.set("id", id);
    v.set("method", method);
    v.set("params", std::move(params));
    return v;
}

minijson::Value makeRpcResponse(int64_t id, minijson::Value result)
{
    minijson::Value v = minijson::Value::object();
    v.set("jsonrpc", "2.0");
    v.set("id", id);
    v.set("result", std::move(result));
    return v;
}

minijson::Value makeRpcError(int64_t id, int code, const std::string &message)
{
    minijson::Value v = minijson::Value::object();
    v.set("jsonrpc", "2.0");
    v.set("id", id);
    minijson::Value err = minijson::Value::object();
    err.set("code", code);
    err.set("message", message);
    v.set("error", std::move(err));
    return v;
}

minijson::Value makeRpcNotification(const std::string &eventName, minijson::Value params)
{
    minijson::Value v = minijson::Value::object();
    v.set("jsonrpc", "2.0");
    v.set("method", eventName);
    v.set("params", std::move(params));
    return v;
}

} // namespace zeropup
