#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace zeropup {

// Compute lowercase hex SHA-256 of an in-memory buffer using Windows CNG (BCrypt).
std::string sha256Bytes(const uint8_t *data, size_t size);
std::string sha256String(const std::string &text);

// Compute lowercase hex SHA-256 of a file on disk. Returns empty string on failure.
std::string sha256File(const std::wstring &filePath);

} // namespace zeropup
