cmake_minimum_required(VERSION 3.23)

project(pm VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
find_package(Sodium 1.0.18 REQUIRED)

# Keep warning flags local to our code rather than modifying dependency builds.
add_library(pm_warnings INTERFACE)
if(MSVC)
    target_compile_options(pm_warnings INTERFACE /W4 /utf-8)
elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(pm_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2
        -Wstrict-prototypes -Wmissing-prototypes
    )
endif()

add_library(pm_core STATIC
    src/audit/audit.c
    src/clock/clock.c
    src/crypto/crypto.c
    src/storage/storage.c
    src/terminal/terminal.c
    src/text/text.c
    src/vault/encryption.c
    src/vault/format.c
    src/vault/payload.c
    src/vault/vault.c
)
if(WIN32)
    target_sources(pm_core PRIVATE
        src/clipboard/clipboard_windows.c
        src/storage/storage_windows.c
        src/terminal/terminal_windows.c
    )
    target_link_libraries(pm_core PRIVATE advapi32 user32)
else()
    target_sources(pm_core PRIVATE
        src/storage/storage_posix.c
        src/terminal/terminal_posix.c
    )
    if(APPLE)
        enable_language(OBJC)
        find_library(PM_APPKIT AppKit REQUIRED)
        find_library(PM_FOUNDATION Foundation REQUIRED)
        target_sources(pm_core PRIVATE src/clipboard/clipboard_macos.m)
        set_source_files_properties(src/clipboard/clipboard_macos.m PROPERTIES
            COMPILE_OPTIONS "-fobjc-arc;-fobjc-arc-exceptions")
        target_link_libraries(pm_core PRIVATE "${PM_APPKIT}" "${PM_FOUNDATION}" objc)
    else()
        target_sources(pm_core PRIVATE src/clipboard/clipboard_linux.c)
    endif()
endif()
target_include_directories(pm_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(pm_core PRIVATE Sodium::Sodium pm_warnings)

add_library(pm_cli STATIC src/cli/cli.c)
target_link_libraries(pm_cli PUBLIC pm_core PRIVATE pm_warnings)

add_executable(pm src/main.c)
target_link_libraries(pm PRIVATE pm_cli pm_warnings)
if(MINGW)
    target_link_options(pm PRIVATE -municode)
endif()

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
