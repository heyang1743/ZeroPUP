# Computes the SHA-256 of the just-built ZeroPUPUI.exe and ZeroPUPPopupBlocker.exe and writes
# a compile-time pinned header included by ZeroPUPGuard.exe so offline/pre-boot binary swaps
# are strictly rejected by ZeroPUP Self-Defense.
if (NOT DEFINED OUT_FILE)
    message(FATAL_ERROR "embed_ui_hash.cmake: OUT_FILE not specified")
endif()

set(HAS_UI "false")
set(UI_SHA256 "")
if (DEFINED UI_EXE AND NOT "${UI_EXE}" STREQUAL "" AND EXISTS "${UI_EXE}")
    file(SHA256 "${UI_EXE}" UI_SHA256)
    string(TOLOWER "${UI_SHA256}" UI_SHA256)
    set(HAS_UI "true")
endif()

set(HAS_POPUP "false")
set(POPUP_SHA256 "")
if (DEFINED POPUP_EXE AND NOT "${POPUP_EXE}" STREQUAL "" AND EXISTS "${POPUP_EXE}")
    file(SHA256 "${POPUP_EXE}" POPUP_SHA256)
    string(TOLOWER "${POPUP_SHA256}" POPUP_SHA256)
    set(HAS_POPUP "true")
endif()

get_filename_component(OUT_DIR "${OUT_FILE}" DIRECTORY)
file(MAKE_DIRECTORY "${OUT_DIR}")

set(NEW_CONTENT
"#pragma once
// Auto-generated at build time -- DO NOT EDIT.
namespace zeropup {
inline constexpr bool kHasCompileTimeUiHashPin = ${HAS_UI};
inline constexpr const char *kPinnedUiSha256 = \"${UI_SHA256}\";
inline constexpr bool kHasCompileTimePopupBlockerHashPin = ${HAS_POPUP};
inline constexpr const char *kPinnedPopupBlockerSha256 = \"${POPUP_SHA256}\";
} // namespace zeropup
")

set(OLD_CONTENT "")
if (EXISTS "${OUT_FILE}")
    file(READ "${OUT_FILE}" OLD_CONTENT)
endif()

if (NOT "${OLD_CONTENT}" STREQUAL "${NEW_CONTENT}")
    file(WRITE "${OUT_FILE}" "${NEW_CONTENT}")
    if (HAS_UI STREQUAL "true")
        message(STATUS "Pinned ZeroPUPUI.exe SHA-256 into ZeroPUPGuard: ${UI_SHA256}")
    endif()
    if (HAS_POPUP STREQUAL "true")
        message(STATUS "Pinned ZeroPUPPopupBlocker.exe SHA-256 into ZeroPUPGuard: ${POPUP_SHA256}")
    endif()
endif()
