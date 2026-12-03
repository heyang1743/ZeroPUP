#pragma once

#include "common/minijson.h"

#include <windows.h>

#include <cstdint>
#include <string>

namespace zeropup {

inline constexpr const wchar_t *kPipeName = L"\\\\.\\pipe\\ZeroPUPApi";
inline constexpr uint32_t kMaxIpcFrameBytes = 8 * 1024 * 1024; // 8 MB safety cap

// Write a 4-byte little-endian length-prefixed UTF-8 frame over a Win32 pipe handle.
bool writePipeFrame(HANDLE hPipe, const std::string &payload);

// Read a 4-byte little-endian length-prefixed UTF-8 frame. Returns false on disconnect/error.
bool readPipeFrame(HANDLE hPipe, std::string &outPayload);

// Convenience JSON-RPC 2.0 builders.
minijson::Value makeRpcRequest(int64_t id, const std::string &method, minijson::Value params);
minijson::Value makeRpcResponse(int64_t id, minijson::Value result);
minijson::Value makeRpcError(int64_t id, int code, const std::string &message);
minijson::Value makeRpcNotification(const std::string &eventName, minijson::Value params);

} // namespace zeropup
