include(FetchContent)

set(OPENSSL_PREBUILT_VERSION "3.5.5" CACHE STRING "OpenSSL version to download if not found")
option(OPENSSL_AUTO_DOWNLOAD "Download prebuilt OpenSSL if not found on the system" ON)

if(DEFINED ENV{OPENSSL_ROOT_DIR} AND NOT OPENSSL_ROOT_DIR)
    set(OPENSSL_ROOT_DIR "$ENV{OPENSSL_ROOT_DIR}")
endif()
if(DEFINED ENV{OPENSSL_ROOT} AND NOT OPENSSL_ROOT_DIR)
    set(OPENSSL_ROOT_DIR "$ENV{OPENSSL_ROOT}")
endif()

list(APPEND CMAKE_PREFIX_PATH
    "C:/Program Files/OpenSSL-Win64"
    "C:/Program Files/OpenSSL"
    "C:/OpenSSL-Win64"
    "C:/OpenSSL"
)

find_package(OpenSSL 3.0 QUIET)

if(OPENSSL_FOUND)
    message(STATUS "OpenSSL ${OPENSSL_VERSION} found: ${OPENSSL_INCLUDE_DIR}")
    return()
endif()

if(NOT OPENSSL_AUTO_DOWNLOAD)
    message(FATAL_ERROR
        "OpenSSL >= 3.0 not found.\n"
        "Install it via one of:\n"
        "  winget install ShiningLight.OpenSSL\n"
        "  choco install openssl\n"
        "  https://slproweb.com/products/Win32OpenSSL.html (Win64 full, NOT Light)\n"
        "\n"
        "Or enable automatic download with -DOPENSSL_AUTO_DOWNLOAD=ON\n"
        "If installed to a custom path, set:\n"
        "  -DOPENSSL_ROOT_DIR=C:/path/to/openssl\n"
        "  or set OPENSSL_ROOT_DIR environment variable\n"
    )
endif()

set(_OPENSSL_DEPS_PATH "${CMAKE_BINARY_DIR}/_deps/openssl_prebuilt-src")
set(_OPENSSL_CACHED FALSE)

if(EXISTS "${_OPENSSL_DEPS_PATH}")
    if(EXISTS "${_OPENSSL_DEPS_PATH}/x64")
        set(_OPENSSL_BASE "${_OPENSSL_DEPS_PATH}")
        set(_OPENSSL_CACHED TRUE)
    else()
        file(GLOB _openssl_cached_candidates LIST_DIRECTORIES true
             "${_OPENSSL_DEPS_PATH}/openssl-*")
        list(LENGTH _openssl_cached_candidates _cached_count)
        if(_cached_count GREATER 0)
            list(GET _openssl_cached_candidates 0 _OPENSSL_BASE)
            set(_OPENSSL_CACHED TRUE)
        endif()
    endif()
endif()

if(NOT _OPENSSL_CACHED)
    message(STATUS "OpenSSL not found on system — downloading ${OPENSSL_PREBUILT_VERSION} ...")

    FetchContent_Declare(
        openssl_prebuilt
        URL "https://download.firedaemon.com/FireDaemon-OpenSSL/openssl-${OPENSSL_PREBUILT_VERSION}.zip"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )

    FetchContent_MakeAvailable(openssl_prebuilt)

    if(EXISTS "${openssl_prebuilt_SOURCE_DIR}/x64")
        set(_OPENSSL_BASE "${openssl_prebuilt_SOURCE_DIR}")
    else()
        file(GLOB _openssl_candidates LIST_DIRECTORIES true
             "${openssl_prebuilt_SOURCE_DIR}/openssl-*")
        list(LENGTH _openssl_candidates _count)
        if(_count EQUAL 0)
            message(FATAL_ERROR
                "OpenSSL download: unexpected archive layout in ${openssl_prebuilt_SOURCE_DIR}")
        endif()
        list(GET _openssl_candidates 0 _OPENSSL_BASE)
    endif()

    message(STATUS "OpenSSL ${OPENSSL_PREBUILT_VERSION} downloaded to ${_OPENSSL_BASE}")
else()
    message(STATUS "OpenSSL ${OPENSSL_PREBUILT_VERSION} (cached download) at ${_OPENSSL_BASE}")
endif()

set(OPENSSL_ROOT           "${_OPENSSL_BASE}/x64")
set(OPENSSL_INCLUDE_DIR    "${OPENSSL_ROOT}/include"          CACHE PATH     "" FORCE)
set(OPENSSL_SSL_LIBRARY    "${OPENSSL_ROOT}/lib/libssl.lib"   CACHE FILEPATH "" FORCE)
set(OPENSSL_CRYPTO_LIBRARY "${OPENSSL_ROOT}/lib/libcrypto.lib" CACHE FILEPATH "" FORCE)

if(NOT EXISTS "${OPENSSL_INCLUDE_DIR}/openssl/ssl.h")
    message(FATAL_ERROR "OpenSSL header not found at ${OPENSSL_INCLUDE_DIR}/openssl/ssl.h")
endif()
if(NOT EXISTS "${OPENSSL_SSL_LIBRARY}")
    message(FATAL_ERROR "OpenSSL libssl not found at ${OPENSSL_SSL_LIBRARY}")
endif()
if(NOT EXISTS "${OPENSSL_CRYPTO_LIBRARY}")
    message(FATAL_ERROR "OpenSSL libcrypto not found at ${OPENSSL_CRYPTO_LIBRARY}")
endif()

add_library(OpenSSL::Crypto UNKNOWN IMPORTED)
set_target_properties(OpenSSL::Crypto PROPERTIES
    IMPORTED_LOCATION             "${OPENSSL_CRYPTO_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
)

add_library(OpenSSL::SSL UNKNOWN IMPORTED)
set_target_properties(OpenSSL::SSL PROPERTIES
    IMPORTED_LOCATION             "${OPENSSL_SSL_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
    INTERFACE_LINK_LIBRARIES      OpenSSL::Crypto
)

set(OPENSSL_FOUND   TRUE)
set(OPENSSL_VERSION "${OPENSSL_PREBUILT_VERSION}")

message(STATUS "OpenSSL ${OPENSSL_PREBUILT_VERSION} ready at ${OPENSSL_ROOT}")
