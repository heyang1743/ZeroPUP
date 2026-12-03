cmake_minimum_required(VERSION 3.21)
project(ZeroPUP VERSION 1.0.0 LANGUAGES CXX)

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
    src/common/ipc_protocol.h
    src/common/ipc_protocol.cpp
)
target_include_directories(zeropup_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(zeropup_common PUBLIC bcrypt advapi32 shell32 ole32 user32)

# 2. Core PUP inspection, detection, scanning & remediation engine
add_library(zeropup_core STATIC
    src/core/types.h
    src/core/inspect/codesign.h
    src/core/inspect/codesign.cpp
    src/core/inspect/pe_metadata.h
    src/core/inspect/pe_metadata.cpp
    src/core/inspect/lnk_parser.h
    src/core/inspect/lnk_parser.cpp
    src/core/rules/rule_store.h
    src/core/rules/rule_store.cpp
    src/core/engines/detector.h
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
)

# 3. Background guard daemon & Windows Service (ZeroPUPGuard.exe)
add_executable(ZeroPUPGuard
    src/guard/main.cpp
    src/guard/service_host.h
    src/guard/service_host.cpp
    src/guard/fs_monitor.h
    src/guard/fs_monitor.cpp
    src/guard/proc_monitor.h
    src/guard/proc_monitor.cpp
    src/guard/rpc_server.h
    src/guard/rpc_server.cpp
)
target_link_libraries(ZeroPUPGuard PRIVATE zeropup_core zeropup_common)
if (MSVC)
    target_compile_options(ZeroPUPGuard PRIVATE $<$<CONFIG:Release>:/guard:cf>)
    target_link_options(ZeroPUPGuard PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT>
    )
endif()

# Copy default rules next to ZeroPUPGuard.exe after build
add_custom_command(TARGET ZeroPUPGuard POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_CURRENT_SOURCE_DIR}/rules
        $<TARGET_FILE_DIR:ZeroPUPGuard>/rules
)

# 4. Native Slint C++20 lightweight desktop UI (ZeroPUPUI.exe)
if (ZEROPUP_BUILD_UI)
    add_subdirectory(src/ui)
endif()

# 5. Unit & Integration Tests
if (ZEROPUP_BUILD_TESTS)
    enable_testing()
    add_executable(zeropup_tests
        tests/test_main.cpp
    )
    target_link_libraries(zeropup_tests PRIVATE zeropup_core zeropup_common)
    add_test(NAME zeropup_tests COMMAND zeropup_tests)
endif()
