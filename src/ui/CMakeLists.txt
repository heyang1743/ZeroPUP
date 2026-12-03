find_package(Slint REQUIRED)

add_executable(ZeroPUPUI WIN32
    src/main.cpp
    src/rpc_client.h
    src/rpc_client.cpp
    src/tray_host.h
    src/tray_host.cpp
    ZeroPUPUI.rc
    ZeroPUPUI.exe.manifest
)

set_target_properties(ZeroPUPUI PROPERTIES
    SLINT_EMBED_RESOURCES "embed-files"
)

slint_target_sources(ZeroPUPUI ui/app.slint)

target_include_directories(ZeroPUPUI PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)

target_link_libraries(ZeroPUPUI PRIVATE
    Slint::Slint
    zeropup_common
    user32
    shell32
    dwmapi
    advapi32
    ole32
    comdlg32
    comctl32
)

if (MSVC)
    target_compile_options(ZeroPUPUI PRIVATE $<$<CONFIG:Release>:/guard:cf>)
    target_link_options(ZeroPUPUI PRIVATE
        $<$<CONFIG:Release>:/GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT>
    )
endif()

# Copy slint_cpp.dll next to ZeroPUPUI.exe after build
add_custom_command(TARGET ZeroPUPUI POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:slint_cpp-shared>
        $<TARGET_FILE_DIR:ZeroPUPUI>
)
