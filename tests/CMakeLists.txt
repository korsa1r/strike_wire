find_package(Qt6 REQUIRED COMPONENTS Test)
find_package(OpenSSL QUIET)

set(TEST_SOURCES
    test_main.cpp
    test_packet_store.h      test_packet_store.cpp
    test_parser_chain.h      test_parser_chain.cpp
    test_tcp_reassembler.h   test_tcp_reassembler.cpp
    test_rules_engine.h      test_rules_engine.cpp
    test_pcap_file.h         test_pcap_file.cpp
    test_sni_extractor.h     test_sni_extractor.cpp
    test_capture_filter.h    test_capture_filter.cpp
    test_tls_decryptor.h     test_tls_decryptor.cpp
    test_session_manager.h   test_session_manager.cpp
    test_http_parser.h       test_http_parser.cpp
    test_http2_parser.h      test_http2_parser.cpp
    test_helpers.h
)

set(CORE_SOURCES
    ${CMAKE_SOURCE_DIR}/src/model/Packet.cpp
    ${CMAKE_SOURCE_DIR}/src/model/ProtocolLayer.cpp
    ${CMAKE_SOURCE_DIR}/src/model/PacketStore.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/ParserChain.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/IPv4Parser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/IPv6Parser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/TcpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/UdpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/IcmpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/HttpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/DnsParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/DhcpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/FtpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/SmtpParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/WebSocketParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/TlsParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/SshParser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/Smb2Parser.cpp
    ${CMAKE_SOURCE_DIR}/src/stream/TcpReassembler.cpp
    ${CMAKE_SOURCE_DIR}/src/stream/UdpTracker.cpp
    ${CMAKE_SOURCE_DIR}/src/stream/IcmpTracker.cpp
    ${CMAKE_SOURCE_DIR}/src/stream/IpTracker.cpp
    ${CMAKE_SOURCE_DIR}/src/stream/ConversationTracker.cpp
    ${CMAKE_SOURCE_DIR}/src/rules/RulesEngine.cpp
    ${CMAKE_SOURCE_DIR}/src/filter/CaptureFilter.cpp
    ${CMAKE_SOURCE_DIR}/src/log/Logger.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/Http2Parser.cpp
    ${CMAKE_SOURCE_DIR}/src/parsers/HpackDecoder.cpp
    ${CMAKE_SOURCE_DIR}/src/pcap/PcapFile.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/TlsDecryptor.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/KeyDerivation.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/SessionKeyStore.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/AesGcmDecryptor.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/AesCbcDecryptor.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/ChaCha20Decryptor.cpp
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/Rc4Decryptor.cpp
    ${CMAKE_SOURCE_DIR}/src/session/SessionManager.cpp
    ${CMAKE_SOURCE_DIR}/src/settings/AppSettings.cpp
)

set(CORE_HEADERS
    ${CMAKE_SOURCE_DIR}/src/model/Packet.h
    ${CMAKE_SOURCE_DIR}/src/model/ProtocolLayer.h
    ${CMAKE_SOURCE_DIR}/src/model/PacketStore.h
    ${CMAKE_SOURCE_DIR}/src/parsers/ParserChain.h
    ${CMAKE_SOURCE_DIR}/src/parsers/IPv4Parser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/IPv6Parser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/TcpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/UdpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/IcmpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/HttpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/DnsParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/DhcpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/FtpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/SmtpParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/WebSocketParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/TlsParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/SshParser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/Smb2Parser.h
    ${CMAKE_SOURCE_DIR}/src/stream/TcpReassembler.h
    ${CMAKE_SOURCE_DIR}/src/stream/UdpTracker.h
    ${CMAKE_SOURCE_DIR}/src/stream/IcmpTracker.h
    ${CMAKE_SOURCE_DIR}/src/stream/IpTracker.h
    ${CMAKE_SOURCE_DIR}/src/stream/ConversationTracker.h
    ${CMAKE_SOURCE_DIR}/src/rules/RulesEngine.h
    ${CMAKE_SOURCE_DIR}/src/rules/Rule.h
    ${CMAKE_SOURCE_DIR}/src/filter/CaptureFilter.h
    ${CMAKE_SOURCE_DIR}/src/log/Logger.h
    ${CMAKE_SOURCE_DIR}/src/parsers/Http2Parser.h
    ${CMAKE_SOURCE_DIR}/src/parsers/HpackDecoder.h
    ${CMAKE_SOURCE_DIR}/src/pcap/PcapFile.h
    ${CMAKE_SOURCE_DIR}/src/tls/SniExtractor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/TlsDecryptor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/KeyDerivation.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/SessionKeyStore.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/IDecryptor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/AesGcmDecryptor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/AesCbcDecryptor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/ChaCha20Decryptor.h
    ${CMAKE_SOURCE_DIR}/src/decrypt/Decryptors/Rc4Decryptor.h
    ${CMAKE_SOURCE_DIR}/src/session/SessionManager.h
    ${CMAKE_SOURCE_DIR}/src/settings/AppSettings.h
)

qt_add_executable(strike_wire_tests ${TEST_SOURCES} ${CORE_SOURCES} ${CORE_HEADERS})

target_include_directories(strike_wire_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${WINDIVERT_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(strike_wire_tests PRIVATE
    Qt6::Widgets
    Qt6::Network
    Qt6::Test
    ${WINDIVERT_LIBRARY}
    OpenSSL::SSL
    OpenSSL::Crypto
    advapi32
)

add_custom_command(TARGET strike_wire_tests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WINDIVERT_DLL}" "$<TARGET_FILE_DIR:strike_wire_tests>"
)

target_compile_definitions(strike_wire_tests PRIVATE SW_TESTING=1)

add_test(NAME strike_wire_tests COMMAND strike_wire_tests)
