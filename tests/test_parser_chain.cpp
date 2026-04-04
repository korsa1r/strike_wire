#include "test_parser_chain.h"
#include <QtTest>
#include "test_helpers.h"
#include "parsers/ParserChain.h"
#include "parsers/IPv4Parser.h"
#include "parsers/TcpParser.h"
#include "parsers/UdpParser.h"
#include "parsers/SshParser.h"

void TestParserChain::parseEmpty()
{
    ParserChain chain;
    Packet pkt;
    chain.parse(pkt);
    QVERIFY(pkt.layers.empty());
    QCOMPARE(pkt.protocolFlags, static_cast<uint16_t>(Packet::kProtoNone));
}

void TestParserChain::parseIpv4Tcp()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,  1234, 80);

    chain.parse(pkt);

    QVERIFY(pkt.layers.size() >= 2);
    QCOMPARE(pkt.layers[0]->name(), QString("IPv4"));
    QCOMPARE(pkt.layers[1]->name(), QString("TCP"));
}

void TestParserChain::parseIpv4Udp()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4UdpPacket(
        10, 0, 0, 1,  8, 8, 8, 8,  12345, 53);

    chain.parse(pkt);

    QVERIFY(pkt.layers.size() >= 2);
    QCOMPARE(pkt.layers[0]->name(), QString("IPv4"));
    QCOMPARE(pkt.layers[1]->name(), QString("UDP"));
}

void TestParserChain::parseIpv4TcpHttp()
{
    ParserChain chain;
    Packet pkt;
    QByteArray httpPayload = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  93, 184, 216, 34,
        54321, 80, 1000, 0x18, httpPayload);

    chain.parse(pkt);

    QVERIFY(pkt.layers.size() >= 3);
    QCOMPARE(pkt.layers.back()->name(), QString("HTTP"));
    QVERIFY(pkt.protocolFlags & Packet::kProtoHTTP);
}

void TestParserChain::parseIpv4UdpDns()
{
    ParserChain chain;
    Packet pkt;

    QByteArray dns;
    dns.append("\xAB\xCD", 2);
    dns.append("\x01\x00", 2);
    dns.append("\x00\x01", 2);
    dns.append("\x00\x00\x00\x00\x00\x00", 6);
    dns.append("\x07" "example" "\x03" "com" "\x00", 13);
    dns.append("\x00\x01", 2);
    dns.append("\x00\x01", 2);

    pkt.rawData = TestHelpers::makeIpv4UdpPacket(
        192, 168, 1, 1,  8, 8, 8, 8,  12345, 53, dns);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoDNS);
    QCOMPARE(pkt.protocol, QString("DNS"));
}

void TestParserChain::parseTruncated()
{
    ParserChain chain;

    Packet pkt;
    pkt.rawData = QByteArray(10, '\x45');
    chain.parse(pkt);

    QVERIFY(pkt.layers.empty());
}

void TestParserChain::parseSetsProtocolFlags()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        1, 2, 3, 4,  5, 6, 7, 8,  80, 443);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoIPv4);
    QVERIFY(pkt.protocolFlags & Packet::kProtoTCP);
    QVERIFY(!(pkt.protocolFlags & Packet::kProtoUDP));
}

void TestParserChain::parseSetsPortsAndIps()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 100,  10, 0, 0, 1,  4321, 8080);

    chain.parse(pkt);

    QCOMPARE(pkt.srcIp, QString("192.168.1.100"));
    QCOMPARE(pkt.dstIp, QString("10.0.0.1"));
    QCOMPARE(pkt.srcPort, static_cast<uint16_t>(4321));
    QCOMPARE(pkt.dstPort, static_cast<uint16_t>(8080));
}

void TestParserChain::parseTlsPort()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  93, 184, 216, 34,
        54321, 443);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoTLS);
}

void TestParserChain::parseSshBanner()
{
    ParserChain chain;
    Packet pkt;
    QByteArray banner = "SSH-2.0-OpenSSH_9.6\r\n";
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        54321, 22, 1000, 0x18, banner);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoSSH);
    QCOMPARE(pkt.protocol, QString("SSH"));
    QVERIFY(pkt.layers.size() >= 3);
    QCOMPARE(pkt.layers.back()->name(), QString("SSH"));

    auto *ssh = dynamic_cast<SshLayer *>(pkt.layers.back().get());
    QVERIFY(ssh != nullptr);
    QCOMPARE(ssh->packetType, SshLayer::PacketType::Banner);
    QCOMPARE(ssh->protoVersion, QString("2.0"));
    QCOMPARE(ssh->softwareVersion, QString("OpenSSH_9.6"));
}

void TestParserChain::parseSshKexInit()
{
    ParserChain chain;
    Packet pkt;

    QByteArray payload;
    QByteArray kexAlgos = "curve25519-sha256";
    QByteArray hostKeyAlgos = "ssh-ed25519";

    uint8_t paddingLen = 8;
    uint8_t msgType = 20;
    QByteArray cookie(16, '\0');

    QByteArray body;
    body.append(static_cast<char>(paddingLen));
    body.append(static_cast<char>(msgType));
    body.append(cookie);

    auto appendNameList = [&body](const QByteArray &names) {
        uint32_t len = static_cast<uint32_t>(names.size());
        uint8_t lenBytes[4] = {
            static_cast<uint8_t>((len >> 24) & 0xFF),
            static_cast<uint8_t>((len >> 16) & 0xFF),
            static_cast<uint8_t>((len >> 8) & 0xFF),
            static_cast<uint8_t>(len & 0xFF)
        };
        body.append(reinterpret_cast<const char *>(lenBytes), 4);
        body.append(names);
    };

    appendNameList(kexAlgos);
    appendNameList(hostKeyAlgos);
    for (int i = 0; i < 8; ++i)
        appendNameList(QByteArray());

    body.append(QByteArray(paddingLen, '\0'));

    uint32_t pktLen = static_cast<uint32_t>(body.size());
    uint8_t pktLenBytes[4] = {
        static_cast<uint8_t>((pktLen >> 24) & 0xFF),
        static_cast<uint8_t>((pktLen >> 16) & 0xFF),
        static_cast<uint8_t>((pktLen >> 8) & 0xFF),
        static_cast<uint8_t>(pktLen & 0xFF)
    };
    payload.append(reinterpret_cast<const char *>(pktLenBytes), 4);
    payload.append(body);

    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        10, 0, 0, 1,  192, 168, 1, 1,
        22, 54321, 2000, 0x18, payload);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoSSH);
    QVERIFY(pkt.layers.size() >= 3);

    auto *ssh = dynamic_cast<SshLayer *>(pkt.layers.back().get());
    QVERIFY(ssh != nullptr);
    QCOMPARE(ssh->packetType, SshLayer::PacketType::BinaryUnencrypted);
    QCOMPARE(ssh->messageType, static_cast<uint8_t>(20));
    QVERIFY(ssh->kexAlgorithms.contains("curve25519-sha256"));
    QVERIFY(ssh->serverHostKeyAlgorithms.contains("ssh-ed25519"));
}

void TestParserChain::parseSshEncrypted()
{
    ParserChain chain;
    Packet pkt;

    QByteArray payload;
    uint32_t pktLen = 32;
    uint8_t pktLenBytes[4] = {
        static_cast<uint8_t>((pktLen >> 24) & 0xFF),
        static_cast<uint8_t>((pktLen >> 16) & 0xFF),
        static_cast<uint8_t>((pktLen >> 8) & 0xFF),
        static_cast<uint8_t>(pktLen & 0xFF)
    };
    payload.append(reinterpret_cast<const char *>(pktLenBytes), 4);
    payload.append(static_cast<char>(8));
    payload.append(static_cast<char>(0xFF));
    payload.append(QByteArray(30, '\xAB'));

    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        54321, 22, 3000, 0x18, payload);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoSSH);

    auto *ssh = dynamic_cast<SshLayer *>(pkt.layers.back().get());
    QVERIFY(ssh != nullptr);
    QCOMPARE(ssh->packetType, SshLayer::PacketType::Encrypted);
    QVERIFY(ssh->summary().contains("Encrypted"));
}

void TestParserChain::parseMalformedIpv4Header()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = QByteArray(40, '\0');
    auto *d = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    d[0] = 0x41;
    d[9] = 6;

    chain.parse(pkt);

    bool hasTcp = false;
    for (const auto &layer : pkt.layers) {
        if (layer->name() == "TCP") hasTcp = true;
    }
    QVERIFY(!hasTcp);
}

void TestParserChain::parseZeroLengthPayload()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1, 54321, 80);

    chain.parse(pkt);

    bool hasHttp = false;
    for (const auto &layer : pkt.layers) {
        if (layer->name() == "HTTP") hasHttp = true;
    }
    QVERIFY(!hasHttp);
}

void TestParserChain::parseHttpNonStandardPort()
{
    ParserChain chain;
    Packet pkt;
    QByteArray httpPayload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 9090, 1000, 0x18, httpPayload);

    chain.parse(pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoHTTP);
    QCOMPARE(pkt.protocol, QString("HTTP"));
}
