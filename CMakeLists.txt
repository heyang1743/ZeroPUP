cmake_minimum_required(VERSION 3.21)
project(ZeroPUP VERSION 1.1.8 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Place all runtime executables (ZeroPUPGuard.exe, ZeroPUPUI.exe, slint_cpp.dll, rules/) together
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

option(ZEROPUP_BUILD_UI "Build native Slint C++20 GUI (ZeroPUPUI)" ON)
option(ZEROPUP_BUILD_TESTS "Build CTest unit and integration tests" ON)

if (MSVC)
    add_compile_options(/utf-8 /W3 /wd4244 /wd4267 /wd4305 /wd4060 /EHsc)
    add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

# 1. Common foundation library
add_library(zeropup_common STATIC
    src/common/minijson.h
    src/common/sha256.h
    src/common/sha256.cpp
    src/common/logger.h
    src/common/logger.cpp
    src/common/paths.h
    src/common/paths.cpp
    src/common/hardening.h
    src/common/hardening.cpp
    src/common/self_defense.h
    src/common/self_defense.cpp
    src/common/ipc_protocol.h
    src/common/ipc_protocol.cpp
)
target_include_directories(zeropup_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(zeropup_common PUBLIC bcrypt advapi32 shell32 ole32 user32 wtsapi32)

# 2. Core PUP inspection, detection, scanning, remediation & integrity engine
add_library(zeropup_core STATIC
    src/core/types.h
    src/core/inspect/codesign.h
    src/core/inspect/codesign.cpp
    src/core/inspect/pe_metadata.h
    src/core/inspect/pe_metadata.cpp
    src/core/inspect/pe_rcdata.h
    src/core/inspect/pe_rcdata.cpp
    src/core/inspect/lnk_parser.h
    src/core/inspect/lnk_parser.cpp
    src/core/inspect/assoc_resolver.h
    src/core/inspect/assoc_resolver.cpp
    src/core/rules/rule_store.h
    src/core/rules/rule_store.cpp
    src/core/engines/detector.h
    src/core/engines/driver_registry_detector.h
    src/core/engines/driver_registry_detector.cpp
    src/core/engines/pup_signature_detector.h
    src/core/engines/pup_signature_detector.cpp
    src/core/engines/pup_metadata_detector.h
    src/core/engines/pup_metadata_detector.cpp
    src/core/engines/persistence_detector.h
    src/core/engines/persistence_detector.cpp
    src/core/engines/engine_registry.h
    src/core/engines/engine_registry.cpp
    src/core/scanner/system_enumerator.h
    src/core/scanner/system_enumerator.cpp
    src/core/scanner/scan_manager.h
    src/core/scanner/scan_manager.cpp
    src/core/remediation/allowlist.h
    src/core/remediation/allowlist.cpp
    src/core/remediation/quarantine.h
    src/core/remediation/quarantine.cpp
    src/core/remediation/cleaner.h
    src/core/remediation/cleaner.cpp
    src/core/remediation/pending_reboot_tracker.h
    src/core/remediation/pending_reboot_tracker.cpp
    src/core/remediation/safe_mode_rescue.h
    src/core/remediation/safe_mode_rescue.cpp
    src/core/security/integrity_guard.h
    src/core/security/integrity_guard.cpp
    src/core/security/system_hardening.h
    src/core/security/system_hardening.cpp
    src/core/security/tamper_auth.h
    src/core/security/tamper_auth.cpp
)
target_include_directories(zeropup_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(zeropup_core PUBLIC
    zeropup_common
    wintrust
    crypt32
    version
    ole32
    oleaut32
    shell32
    uuid
    taskschd
    psapi
    advapi32
    fltlib
    netapi32
)

# 3. Compile-time embedded popup rules baseline + Standalone Pure Win32 Popup Blocker (Win7 SP1 ~ Win11)
set(ZEROPUP_GENERATED_DIR "${CMAKE_BINARY_DIR}/generated")
set(ZEROPUP_UI_HASH_HEADER "${ZEROPUP_GENERATED_DIR}/ui_hash_pin.h")
set(ZEROPUP_EMBEDDED_POPUP_HEADER "${ZEROPUP_GENERATED_DIR}/embedded_popup_rules.h")
file(MAKE_DIRECTORY "${ZEROPUP_GENERATED_DIR}")
if (NOT EXISTS "${ZEROPUP_UI_HASH_HEADER}")
    file(WRITE "${ZEROPUP_UI_HASH_HEADER}"
"#pragma once
namespace zeropup {
inline constexpr bool kHasCompileTimeUiHashPin = false;
inline constexpr const char *kPinnedUiSha256 = \"\";
inline constexpr bool kHasCompileTimePopupBlockerHashPin = false;
inline constexpr const char *kPinnedPopupBlockerSha256 = \"\";
} // namespace zeropup
")
endif()

add_custom_command(
    OUTPUT "${ZEROPUP_EMBEDDED_POPUP_HEADER}"
    COMMAND ${CMAKE_COMMAND}
        -DIN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/rules/popup_rules.json
        -DOUT_FILE=${ZEROPUP_EMBEDDED_POPUP_HEADER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_popup_rules.cmake
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/rules/popup_rules.json"
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_popup_rules.cmake"
    COMMENT "Embedding rules/popup_rules.json baseline into .rdata header"
)
add_custom_target(generate_embedded_popup_rules ALL DEPENDS "${ZEROPUP_EMBEDDED_POPUP_HEADER}")

add_executable(ZeroPUPPopupBlocker WIN32
    src/popup/main.cpp
    src/popup/popup_engine.h
    src/popup/popup_engine.cpp
    src/popup/popup_monitor.h
    src/popup/popup_monitor.cpp
    src/popup/toast_auditor.h
    src/popup/toast_auditor.cpp
    src/popup/popup_window.h
    src/popup/popup_window.cpp
    src/popup/ZeroPUPPopupBlocker.rc
    src/popup/ZeroPUPPopupBlocker.exe.manifest
)
target_include_directories(ZeroPUPPopupBlocker PRIVATE "${ZEROPUP_GENERATED_DIR}")
target_link_libraries(ZeroPUPPopupBlocker PRIVATE
    zeropup_common
    user32
    gdi32
    comctl32
    comdlg32
    shell32
    advapi32
    ole32
)
add_dependencies(ZeroPUPPopupBlocker generate_embedded_popup_rules)
if (MSVC)
    target_compile_options(ZeroPUPPopupBlocker PRIVATE $<$<CONFIG:Release>:/guard:cf>)
    target_link_options(ZeroPUPPopupBlocker PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT>
    )
endif()

# 4. Native Slint C++20 lightweight desktop UI (ZeroPUPUI.exe)
# Built BEFORE ZeroPUPGuard so both ZeroPUPUI.exe and ZeroPUPPopupBlocker.exe SHA-256 are pinned at compile time!
if (ZEROPUP_BUILD_UI)
    add_subdirectory(src/ui)
    add_custom_target(generate_ui_hash_pin ALL
        COMMAND ${CMAKE_COMMAND}
            -DUI_EXE=$<TARGET_FILE:ZeroPUPUI>
            -DPOPUP_EXE=$<TARGET_FILE:ZeroPUPPopupBlocker>
            -DOUT_FILE=${ZEROPUP_UI_HASH_HEADER}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_ui_hash.cmake
        DEPENDS ZeroPUPUI ZeroPUPPopupBlocker
        COMMENT "Computing compile-time SHA-256 pins for ZeroPUPUI.exe and ZeroPUPPopupBlocker.exe"
    )
else()
    add_custom_target(generate_ui_hash_pin ALL
        COMMAND ${CMAKE_COMMAND}
            -DPOPUP_EXE=$<TARGET_FILE:ZeroPUPPopupBlocker>
            -DOUT_FILE=${ZEROPUP_UI_HASH_HEADER}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_ui_hash.cmake
        DEPENDS ZeroPUPPopupBlocker
        COMMENT "Computing compile-time SHA-256 pin for ZeroPUPPopupBlocker.exe"
    )
endif()

# 4. Windows Service daemon (ZeroPUPGuard.exe)
add_executable(ZeroPUPGuard
    src/guard/main.cpp
    src/guard/service_host.h
    src/guard/service_host.cpp
    src/guard/fs_monitor.h
    src/guard/fs_monitor.cpp
    src/guard/proc_monitor.h
    src/guard/proc_monitor.cpp
    src/guard/registry_monitor.h
    src/guard/registry_monitor.cpp
    src/guard/rpc_server.h
    src/guard/rpc_server.cpp
    src/guard/win32_auth_dialog.h
    src/guard/win32_auth_dialog.cpp
    src/guard/ZeroPUPGuard.rc
)
target_include_directories(ZeroPUPGuard PRIVATE "${ZEROPUP_GENERATED_DIR}")
target_link_libraries(ZeroPUPGuard PRIVATE zeropup_core zeropup_common gdi32)
add_dependencies(ZeroPUPGuard generate_ui_hash_pin)
if (MSVC)
    target_compile_options(ZeroPUPGuard PRIVATE $<$<CONFIG:Release>:/guard:cf>)
    target_link_options(ZeroPUPGuard PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT>
    )
endif()

# Always sync external rules/*.json next to ZeroPUPGuard.exe on every build (even when only JSON rules change)
add_custom_target(sync_zeropup_rules ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory $<TARGET_FILE_DIR:ZeroPUPGuard>/rules
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_CURRENT_SOURCE_DIR}/rules
        $<TARGET_FILE_DIR:ZeroPUPGuard>/rules
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_CURRENT_SOURCE_DIR}/deploy/ZeroPUP-Win7-Console.bat
        $<TARGET_FILE_DIR:ZeroPUPGuard>/ZeroPUP-Win7-Console.bat
    COMMENT "Syncing rules/*.json and Win7 console script to runtime output directory"
)
add_dependencies(ZeroPUPGuard sync_zeropup_rules)

# Bundle MSVC C++ runtime DLLs alongside ZeroPUP binaries so clean Windows VMs / PCs start ZeroPUPGuardSvc without missing VCRUNTIME140.dll
if (MSVC)
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS_SKIP TRUE)
    include(InstallRequiredSystemLibraries)
    if (CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS)
        add_custom_command(TARGET ZeroPUPGuard POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                ${CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS}
                $<TARGET_FILE_DIR:ZeroPUPGuard>
            COMMENT "Copying MSVC redistributable runtime DLLs next to ZeroPUPGuard.exe"
        )
    endif()
endif()

# 5. Unit & Integration Tests
if (ZEROPUP_BUILD_TESTS)
    enable_testing()
    add_executable(zeropup_tests
        tests/test_main.cpp
        src/guard/registry_monitor.h
        src/guard/registry_monitor.cpp
        src/guard/rpc_server.h
        src/guard/rpc_server.cpp
        src/guard/win32_auth_dialog.h
        src/guard/win32_auth_dialog.cpp
        src/popup/popup_engine.h
        src/popup/popup_engine.cpp
        src/popup/toast_auditor.h
        src/popup/toast_auditor.cpp
    )
    target_include_directories(zeropup_tests PRIVATE "${ZEROPUP_GENERATED_DIR}")
    target_link_libraries(zeropup_tests PRIVATE zeropup_core zeropup_common gdi32)
    target_compile_definitions(zeropup_tests PRIVATE ZEROPUP_SOURCE_RULES_DIR=L"${CMAKE_CURRENT_SOURCE_DIR}/rules")
    add_dependencies(zeropup_tests sync_zeropup_rules generate_embedded_popup_rules generate_ui_hash_pin)
    add_test(NAME zeropup_tests COMMAND zeropup_tests)
endif()
