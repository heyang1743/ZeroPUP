# Computes the SHA-256 of the just-built ZeroPUPUI.exe and writes a compile-time
# pinned header included by ZeroPUPGuard.exe so offline/pre-boot UI binary swaps
# are strictly rejected by ZeroPUP Self-Defense.
if (NOT DEFINED UI_EXE OR NOT EXISTS "${UI_EXE}")
    message(FATAL_ERROR "embed_ui_hash.cmake: UI_EXE not found: '${UI_EXE}'")
endif()
if (NOT DEFINED OUT_FILE)
    message(FATAL_ERROR "embed_ui_hash.cmake: OUT_FILE not specified")
endif()

file(SHA256 "${UI_EXE}" UI_SHA256)
string(TOLOWER "${UI_SHA256}" UI_SHA256)

get_filename_component(OUT_DIR "${OUT_FILE}" DIRECTORY)
file(MAKE_DIRECTORY "${OUT_DIR}")

set(NEW_CONTENT
"#pragma once
// Auto-generated at build time from ZeroPUPUI.exe -- DO NOT EDIT.
namespace zeropup {
inline constexpr bool kHasCompileTimeUiHashPin = true;
inline constexpr const char *kPinnedUiSha256 = \"${UI_SHA256}\";
} // namespace zeropup
")

set(OLD_CONTENT "")
if (EXISTS "${OUT_FILE}")
    file(READ "${OUT_FILE}" OLD_CONTENT)
endif()

if (NOT "${OLD_CONTENT}" STREQUAL "${NEW_CONTENT}")
    file(WRITE "${OUT_FILE}" "${NEW_CONTENT}")
    message(STATUS "Pinned ZeroPUPUI.exe SHA-256 into ZeroPUPGuard: ${UI_SHA256}")
endif()
