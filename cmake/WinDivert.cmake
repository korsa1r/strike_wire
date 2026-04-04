include(FetchContent)

set(WINDIVERT_VERSION "2.2.2" CACHE STRING "WinDivert version to use")
set(WINDIVERT_ROOT "" CACHE PATH "Path to WinDivert installation (contains include/ and x64/)")

macro(_windivert_validate _dir)
    if(NOT _WINDIVERT_FOUND)
        if(EXISTS "${_dir}/include/windivert.h" AND EXISTS "${_dir}/x64/WinDivert.lib")
            set(WINDIVERT_INCLUDE_DIR "${_dir}/include")
            set(WINDIVERT_LIBRARY     "${_dir}/x64/WinDivert.lib")
            set(WINDIVERT_DLL         "${_dir}/x64/WinDivert.dll")
            set(WINDIVERT_SYS         "${_dir}/x64/WinDivert64.sys")
            set(_WINDIVERT_FOUND TRUE)
            set(_WINDIVERT_LOCATION "${_dir}")
        endif()
    endif()
endmacro()

set(_WINDIVERT_FOUND FALSE)

if(WINDIVERT_ROOT)
    _windivert_validate("${WINDIVERT_ROOT}")
    if(_WINDIVERT_FOUND)
        message(STATUS "WinDivert ${WINDIVERT_VERSION} found at WINDIVERT_ROOT: ${_WINDIVERT_LOCATION}")
        return()
    endif()
endif()

if(DEFINED ENV{WINDIVERT_ROOT})
    _windivert_validate("$ENV{WINDIVERT_ROOT}")
    if(_WINDIVERT_FOUND)
        message(STATUS "WinDivert ${WINDIVERT_VERSION} found via WINDIVERT_ROOT env: ${_WINDIVERT_LOCATION}")
        return()
    endif()
endif()

foreach(_path "C:/Program Files/WinDivert" "C:/WinDivert")
    _windivert_validate("${_path}")
    if(_WINDIVERT_FOUND)
        message(STATUS "WinDivert ${WINDIVERT_VERSION} found at ${_WINDIVERT_LOCATION}")
        return()
    endif()
endforeach()

set(_DEPS_PATH "${CMAKE_BINARY_DIR}/_deps/windivert-src")
_windivert_validate("${_DEPS_PATH}")
if(_WINDIVERT_FOUND)
    message(STATUS "WinDivert ${WINDIVERT_VERSION} (cached download) at ${_WINDIVERT_LOCATION}")
    return()
endif()

message(STATUS "WinDivert not found — downloading ${WINDIVERT_VERSION} ...")

FetchContent_Declare(
    windivert
    URL "https://github.com/basil00/WinDivert/releases/download/v${WINDIVERT_VERSION}/WinDivert-${WINDIVERT_VERSION}-A.zip"
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_MakeAvailable(windivert)

set(WINDIVERT_INCLUDE_DIR "${windivert_SOURCE_DIR}/include")
set(WINDIVERT_LIBRARY     "${windivert_SOURCE_DIR}/x64/WinDivert.lib")
set(WINDIVERT_DLL         "${windivert_SOURCE_DIR}/x64/WinDivert.dll")
set(WINDIVERT_SYS         "${windivert_SOURCE_DIR}/x64/WinDivert64.sys")

if(NOT EXISTS "${WINDIVERT_INCLUDE_DIR}/windivert.h")
    message(FATAL_ERROR "WinDivert header not found at ${WINDIVERT_INCLUDE_DIR}/windivert.h")
endif()
if(NOT EXISTS "${WINDIVERT_LIBRARY}")
    message(FATAL_ERROR "WinDivert library not found at ${WINDIVERT_LIBRARY}")
endif()

message(STATUS "WinDivert ${WINDIVERT_VERSION} downloaded to ${windivert_SOURCE_DIR}")
