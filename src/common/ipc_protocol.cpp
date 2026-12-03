#include "common/ipc_protocol.h"

#include <vector>

namespace zeropup {

namespace {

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
