cmake_minimum_required(VERSION 3.24)
project(strike_wire VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

if(DEFINED ENV{QT_PREFIX_PATH} AND NOT CMAKE_PREFIX_PATH)
    list(APPEND CMAKE_PREFIX_PATH "$ENV{QT_PREFIX_PATH}")
endif()

find_package(Qt6 QUIET COMPONENTS Widgets Network Concurrent)
if(NOT Qt6_FOUND)
    message(FATAL_ERROR
        "Qt6 not found. Provide the path to your Qt MSVC installation:\n"
        "  -DCMAKE_PREFIX_PATH=C:/Qt/6.x.x/msvc2022_64\n"
        "  or set QT_PREFIX_PATH environment variable\n"
        "  or use build.bat which sets a default"
    )
endif()

include(cmake/WinDivert.cmake)

include(cmake/OpenSSL.cmake)

set(SOURCES
    src/main.cpp
    src/model/ProtocolLayer.cpp
    src/model/Packet.cpp
    src/parsers/ParserChain.cpp
    src/parsers/IPv4Parser.cpp
    src/parsers/IPv6Parser.cpp
    src/parsers/TcpParser.cpp
    src/parsers/UdpParser.cpp
    src/parsers/IcmpParser.cpp
    src/parsers/HttpParser.cpp
    src/parsers/Http2Parser.cpp
    src/parsers/HpackDecoder.cpp
    src/parsers/DnsParser.cpp
    src/parsers/DhcpParser.cpp
    src/parsers/FtpParser.cpp
    src/parsers/SmtpParser.cpp
    src/parsers/WebSocketParser.cpp
    src/parsers/TlsParser.cpp
    src/parsers/SshParser.cpp
    src/parsers/Smb2Parser.cpp
    src/model/PacketStore.cpp
    src/filter/CaptureFilter.cpp
    src/capture/CaptureEngine.cpp
    src/capture/ProcessResolver.cpp
    src/pcap/PcapFile.cpp
    src/stream/TcpReassembler.cpp
    src/stream/UdpTracker.cpp
    src/stream/IcmpTracker.cpp
    src/stream/IpTracker.cpp
    src/stream/ConversationTracker.cpp
    src/rules/RulesEngine.cpp
    src/ui/MainWindow.cpp
    src/ui/CaptureToolbar.cpp
    src/ui/StreamsToolbar.cpp
    src/ui/RulesToolbar.cpp
    src/ui/EditorToolbar.cpp
    src/ui/ConsoleToolbar.cpp
    src/ui/PacketDetailPanel.cpp
    src/ui/SearchBar.cpp
    src/ui/PacketTimelineWidget.cpp
    src/ui/ProtocolTreeWidget.cpp
    src/ui/HexViewWidget.cpp
    src/ui/FilterLineEdit.cpp
    src/ui/FilterChipEdit.cpp
    src/ui/FilterManagerDialog.cpp
    src/ui/StreamPanel.cpp
    src/ui/TcpFlagsDialog.cpp
    src/ui/InterceptBar.cpp
    src/ui/PacketCodeEditor.cpp
    src/ui/PacketEditorWidget.cpp
    src/ui/NewPacketDialog.cpp
    src/ui/ExportDialog.cpp
    src/ui/ImportDialog.cpp
    src/packet/PacketFormat.cpp
    src/ui/RulesPanel.cpp
    src/ui/RuleEditDialog.cpp
    src/ui/ShortcutToast.cpp
    src/ui/CaInstallDialog.cpp
    src/startup/StartupChecker.cpp
    src/tls/CertificateAuthority.cpp
    src/tls/CertificateCache.cpp
    src/tls/TlsProxyServer.cpp
    src/tls/TlsProxyConnection.cpp
    src/tls/TlsRedirector.cpp
    src/tls/TlsMitmController.cpp
    src/session/SessionManager.cpp
    src/settings/AppSettings.cpp
    src/ui/SettingsDialog.cpp
    src/log/Logger.cpp
    src/ui/ConsolePanel.cpp
    src/ui/StatsPanel.cpp
    src/ui/StatsToolbar.cpp
    src/keyscan/EtwProcessTracker.cpp
    src/decrypt/SessionKeyStore.cpp
    src/decrypt/KeyDerivation.cpp
    src/decrypt/TlsDecryptor.cpp
src/decrypt/Decryptors/AesGcmDecryptor.cpp
    src/decrypt/Decryptors/AesCbcDecryptor.cpp
    src/decrypt/Decryptors/ChaCha20Decryptor.cpp
    src/decrypt/Decryptors/Rc4Decryptor.cpp
)

set(HEADERS
    src/model/ProtocolLayer.h
    src/model/Packet.h
    src/parsers/ParserChain.h
    src/parsers/IPv4Parser.h
    src/parsers/IPv6Parser.h
    src/parsers/TcpParser.h
    src/parsers/UdpParser.h
    src/parsers/IcmpParser.h
    src/parsers/HttpParser.h
    src/parsers/Http2Parser.h
    src/parsers/HpackDecoder.h
    src/parsers/DnsParser.h
    src/parsers/DhcpParser.h
    src/parsers/FtpParser.h
    src/parsers/SmtpParser.h
    src/parsers/WebSocketParser.h
    src/parsers/TlsParser.h
    src/parsers/SshParser.h
    src/parsers/Smb2Parser.h
    src/utils/ChecksumUtils.h
    src/model/PacketStore.h
    src/filter/CaptureFilter.h
    src/capture/CaptureEngine.h
    src/capture/ProcessResolver.h
    src/pcap/PcapFile.h
    src/stream/TcpReassembler.h
    src/stream/UdpTracker.h
    src/stream/IcmpTracker.h
    src/stream/IpTracker.h
    src/stream/ConversationTracker.h
    src/rules/Rule.h
    src/rules/RulesEngine.h
    src/ui/MainWindow.h
    src/ui/ToolbarHelper.h
    src/ui/CaptureToolbar.h
    src/ui/StreamsToolbar.h
    src/ui/RulesToolbar.h
    src/ui/EditorToolbar.h
    src/ui/ConsoleToolbar.h
    src/ui/PacketDetailPanel.h
    src/ui/SearchBar.h
    src/ui/PacketTimelineWidget.h
    src/ui/ProtocolTreeWidget.h
    src/ui/ProtocolColors.h
    src/ui/HexViewWidget.h
    src/ui/FilterLineEdit.h
    src/ui/FilterChipEdit.h
    src/ui/FilterManagerDialog.h
    src/filter/SavedFilter.h
    src/ui/StreamPanel.h
    src/ui/TcpFlagsDialog.h
    src/ui/InterceptBar.h
    src/ui/PacketCodeEditor.h
    src/ui/PacketEditorWidget.h
    src/ui/NewPacketDialog.h
    src/ui/ExportDialog.h
    src/ui/ImportDialog.h
    src/packet/PacketFormat.h
    src/utils/Limits.h
    src/utils/PacketEditUtils.h
    src/utils/PacketNameUtils.h
    src/ui/RulesPanel.h
    src/ui/RuleEditDialog.h
    src/ui/ShortcutToast.h
    src/ui/CaInstallDialog.h
    src/startup/StartupChecker.h
    src/tls/SniExtractor.h
    src/tls/CertificateAuthority.h
    src/tls/CertificateCache.h
    src/tls/TlsProxyServer.h
    src/tls/TlsProxyConnection.h
    src/tls/TlsRedirector.h
    src/tls/TlsMitmController.h
    src/session/SessionManager.h
    src/settings/AppSettings.h
    src/ui/SettingsDialog.h
    src/log/Logger.h
    src/ui/ConsolePanel.h
    src/ui/StatsPanel.h
    src/ui/StatsToolbar.h
    src/keyscan/EtwProcessTracker.h
    src/decrypt/SessionKeyStore.h
    src/decrypt/KeyDerivation.h
    src/decrypt/TlsDecryptor.h
src/decrypt/Decryptors/IDecryptor.h
    src/decrypt/Decryptors/AesGcmDecryptor.h
    src/decrypt/Decryptors/AesCbcDecryptor.h
    src/decrypt/Decryptors/ChaCha20Decryptor.h
    src/decrypt/Decryptors/Rc4Decryptor.h
)

qt_add_executable(strike_wire WIN32 ${SOURCES} ${HEADERS} resources/app.rc)

qt_add_resources(strike_wire "icons"
    PREFIX "/"
    BASE "resources"
    FILES
        resources/icons/app-icon.svg
        resources/icons/banner.svg
        resources/icons/start.svg
        resources/icons/stop.svg
        resources/icons/pause.svg
        resources/icons/resume.svg
        resources/icons/clear.svg
        resources/icons/go-first.svg
        resources/icons/go-last.svg
        resources/icons/auto-scroll.svg
        resources/icons/search.svg
        resources/icons/tls.svg
        resources/icons/filter.svg
        resources/icons/send.svg
        resources/icons/add-rule.svg
        resources/icons/remove-rule.svg
        resources/icons/edit-rule.svg
        resources/icons/move-up.svg
        resources/icons/move-down.svg
        resources/icons/tab-packets.svg
        resources/icons/tab-streams.svg
        resources/icons/tab-rules.svg
        resources/icons/tab-editor.svg
        resources/icons/follow-stream.svg
        resources/icons/replay.svg
        resources/icons/edit-replay.svg
        resources/icons/replay-n.svg
        resources/icons/undo.svg
        resources/icons/redo.svg
        resources/icons/cut.svg
        resources/icons/copy.svg
        resources/icons/paste.svg
        resources/icons/select-all.svg
        resources/icons/rename.svg
        resources/icons/close-tab.svg
        resources/icons/settings-appearance.svg
        resources/icons/settings-performance.svg
        resources/icons/settings-capture.svg
        resources/icons/settings-network.svg
        resources/icons/settings-accessibility.svg
        resources/icons/settings-hexview.svg
        resources/icons/settings-export.svg
        resources/icons/tab-console.svg
        resources/icons/forward.svg
        resources/icons/forward-all.svg
        resources/icons/drop.svg
        resources/icons/drop-all.svg
        resources/icons/tab-stats.svg
        resources/icons/forward-queue.svg
        resources/icons/lock-badge.svg
        resources/icons/mode-sniff.svg
        resources/icons/mode-intercept.svg
)

target_include_directories(strike_wire PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${WINDIVERT_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(strike_wire PRIVATE
    Qt6::Widgets
    Qt6::Network
    Qt6::Concurrent
    ${WINDIVERT_LIBRARY}
    OpenSSL::SSL
    OpenSSL::Crypto
    crypt32
    iphlpapi
    psapi
    advapi32
    shell32
)

if(MSVC)
    target_link_options(strike_wire PRIVATE
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    )
    target_compile_options(strike_wire PRIVATE /W4)
endif()

target_compile_definitions(strike_wire PRIVATE
    APP_VERSION_STR="${PROJECT_VERSION}"
)



add_custom_command(TARGET strike_wire POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:strike_wire>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WINDIVERT_SYS}" "$<TARGET_FILE_DIR:strike_wire>"
)

get_target_property(OPENSSL_SSL_LOC OpenSSL::SSL IMPORTED_LOCATION)
get_target_property(OPENSSL_CRYPTO_LOC OpenSSL::Crypto IMPORTED_LOCATION)
if(OPENSSL_SSL_LOC)
    get_filename_component(OPENSSL_BIN_DIR "${OPENSSL_SSL_LOC}" DIRECTORY)
    file(GLOB OPENSSL_DLLS "${OPENSSL_BIN_DIR}/../bin/libssl*.dll" "${OPENSSL_BIN_DIR}/../bin/libcrypto*.dll")
    foreach(DLL ${OPENSSL_DLLS})
        add_custom_command(TARGET strike_wire POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${DLL}" "$<TARGET_FILE_DIR:strike_wire>"
        )
    endforeach()
endif()

find_program(WINDEPLOYQT windeployqt HINTS "${Qt6_DIR}/../../../bin")
if(WINDEPLOYQT)
    add_custom_command(TARGET strike_wire POST_BUILD
        COMMAND "${WINDEPLOYQT}"
            --no-translations
            --no-opengl-sw
            --no-system-d3d-compiler
            "$<TARGET_FILE:strike_wire>"
    )
endif()

option(BUILD_TESTING "Build unit tests" ON)
if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(tests)
endif()
