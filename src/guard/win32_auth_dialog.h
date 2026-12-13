#pragma once

#include "common/minijson.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace zeropup {

using PipeCallFn = std::function<bool(
        const std::string &method, const minijson::Value &params,
        minijson::Value &outResult, std::string &outError)>;

// Converts server-rendered RGBA (width * height * 4) bytes into Win32 top-down 32bpp BGRA for StretchDIBits.
bool rgbaToTopDownBgra(
        const std::vector<uint8_t> &rgba, int width, int height, std::vector<uint8_t> &outBgra);

// Pure Win32 USER32/GDI32 modal anti-OCR challenge dialog (works on Windows 7 SP1 through Windows 11
// with zero Slint/D3D12/WinRT dependencies). Never holds plaintext codes client-side; all verification
// runs against ZeroPUPGuardSvc via authenticated named pipe RPC.
bool runWin32ChallengeDialog(
        const std::string &actionScope,
        const std::wstring &dialogTitle,
        const std::wstring &promptText,
        const PipeCallFn &pipeCall,
        std::string &outTicket,
        std::string &outError);

} // namespace zeropup
