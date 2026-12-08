#pragma once

#include "core/types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace zeropup {

// Pure read-only PE Export Table & RT_RCDATA Synaptics infector parser (never loads or executes target PE).
void inspectPeExportsAndSynaptics(const std::wstring &filePath, PeMetadata &meta);

// In-memory byte-buffer entry point (used both by memory-mapped file inspection and deterministic unit tests).
void inspectPeExportsAndSynapticsFromBytes(const uint8_t *data, size_t size, PeMetadata &meta);

// Extracts and validates the original clean PE embedded inside Synaptics' RT_RCDATA\EXERESX resource.
bool extractSynapticsCleanPayload(
        const std::wstring &infectedExePath, std::vector<uint8_t> &outCleanPe, std::string &outError);

bool extractSynapticsCleanPayloadFromBytes(
        const uint8_t *data, size_t size, std::vector<uint8_t> &outCleanPe, std::string &outError);

} // namespace zeropup
