# Find installed headers and library, optionally using pkg-config as a hint.
# A custom installation can be selected with Sodium_ROOT or CMAKE_PREFIX_PATH.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(PC_Sodium QUIET libsodium)
endif()

find_path(Sodium_INCLUDE_DIR
    NAMES sodium.h
    HINTS ${PC_Sodium_INCLUDE_DIRS}
    PATH_SUFFIXES include
)
find_library(Sodium_LIBRARY
    NAMES sodium libsodium
    HINTS ${PC_Sodium_LIBRARY_DIRS}
    PATH_SUFFIXES lib lib64
)

# Read the selected headers rather than a potentially unrelated pkg-config file.
unset(Sodium_VERSION)
if(Sodium_INCLUDE_DIR AND EXISTS "${Sodium_INCLUDE_DIR}/sodium/version.h")
    file(STRINGS "${Sodium_INCLUDE_DIR}/sodium/version.h" _sodium_version_line
        REGEX "^#[ \t]*define[ \t]+SODIUM_VERSION_STRING[ \t]+\"")
    if(_sodium_version_line MATCHES "\"([0-9]+\\.[0-9]+\\.[0-9]+)[^\"]*\"")
        set(Sodium_VERSION "${CMAKE_MATCH_1}")
    endif()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Sodium
    REQUIRED_VARS Sodium_LIBRARY Sodium_INCLUDE_DIR Sodium_VERSION
    VERSION_VAR Sodium_VERSION
    REASON_FAILURE_MESSAGE
        "Install libsodium development headers and library (Ubuntu: libsodium-dev, macOS: brew install libsodium). For a custom or Windows installation, set Sodium_ROOT or Sodium_INCLUDE_DIR and Sodium_LIBRARY."
)

option(PM_SODIUM_STATIC "Use a static libsodium library (required for static linking on Windows)" OFF)

if(Sodium_FOUND AND NOT TARGET Sodium::Sodium)
    add_library(Sodium::Sodium UNKNOWN IMPORTED)
    set_target_properties(Sodium::Sodium PROPERTIES
        IMPORTED_LOCATION "${Sodium_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${Sodium_INCLUDE_DIR}"
    )
    if(WIN32 AND PM_SODIUM_STATIC)
        set_property(TARGET Sodium::Sodium PROPERTY
            INTERFACE_COMPILE_DEFINITIONS "SODIUM_STATIC=1;SODIUM_EXPORT=")
    endif()
endif()

mark_as_advanced(Sodium_INCLUDE_DIR Sodium_LIBRARY)
