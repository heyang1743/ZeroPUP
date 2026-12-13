# Embeds rules/popup_rules.json into a compile-time .rdata C++ byte array so built-in
# popup blocking rules keep working even if malware deletes or wipes rules/popup_rules.json on disk.
if (NOT DEFINED IN_FILE OR NOT EXISTS "${IN_FILE}")
    message(FATAL_ERROR "embed_popup_rules.cmake: IN_FILE not found: '${IN_FILE}'")
endif()
if (NOT DEFINED OUT_FILE)
    message(FATAL_ERROR "embed_popup_rules.cmake: OUT_FILE not specified")
endif()

file(READ "${IN_FILE}" HEX_DATA HEX)
string(LENGTH "${HEX_DATA}" HEX_LEN)
math(EXPR BYTE_COUNT "${HEX_LEN} / 2")
string(REGEX REPLACE "([0-9a-fA-F][0-9a-fA-F])" "0x\\1," BYTE_CSV "${HEX_DATA}")

get_filename_component(OUT_DIR "${OUT_FILE}" DIRECTORY)
file(MAKE_DIRECTORY "${OUT_DIR}")

set(NEW_CONTENT
"#pragma once
#include <cstddef>
// Auto-generated at build time from rules/popup_rules.json -- DO NOT EDIT.
namespace zeropup {
inline constexpr unsigned char kEmbeddedPopupRulesBytes[] = {
${BYTE_CSV}0x00
};
inline constexpr size_t kEmbeddedPopupRulesSize = ${BYTE_COUNT};
} // namespace zeropup
")

set(OLD_CONTENT "")
if (EXISTS "${OUT_FILE}")
    file(READ "${OUT_FILE}" OLD_CONTENT)
endif()

if (NOT "${OLD_CONTENT}" STREQUAL "${NEW_CONTENT}")
    file(WRITE "${OUT_FILE}" "${NEW_CONTENT}")
    message(STATUS "Embedded popup_rules.json (${BYTE_COUNT} bytes) into ${OUT_FILE}")
endif()
