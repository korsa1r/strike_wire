#include "test_tcp_reassembler.h"
#include <QtTest>
#include "test_helpers.h"
#include "stream/TcpReassembler.h"
#include "parsers/ParserChain.h"

static Packet makeParsedTcpPacket(
    uint8_t s0, uint8_t s1, uint8_t s2, uint8_t s3,
    uint8_t d0, uint8_t d1, uint8_t d2, uint8_t d3,
    uint16_t srcPort, uint16_t dstPort,
    uint32_t seqNum, uint8_t tcpFlags,
    const QByteArray &payload = {})
{
    static ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        s0, s1, s2, s3, d0, d1, d2, d3,
        srcPort, dstPort, seqNum, tcpFlags, payload);
    pkt.timestamp = QDateTime::currentDateTimeUtc();
    chain.parse(pkt);
    return pkt;
}

void TestTcpReassembler::ignoresNonTcp()
{
    TcpReassembler r;
    Packet udp;
    udp.rawData = TestHelpers::makeIpv4UdpPacket(
        1, 2, 3, 4,  5, 6, 7, 8,  1234, 53);
    ParserChain chain;
    chain.parse(udp);

    r.processPacket(0, udp);
    QCOMPARE(r.streamCount(), 0);
}

void TestTcpReassembler::createsStream()
{
    TcpReassembler r;
    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1000, 0x02);

    r.processPacket(0, syn);
    QCOMPARE(r.streamCount(), 1);
}

void TestTcpReassembler::streamKeyNormalization()
{
    StreamKey k1{"1.2.3.4", "5.6.7.8", 1000, 80};
    StreamKey k2{"5.6.7.8", "1.2.3.4", 80, 1000};

    StreamKey n1 = k1.normalized();
    StreamKey n2 = k2.normalized();

    QCOMPARE(n1.srcIp, n2.srcIp);
    QCOMPARE(n1.dstIp, n2.dstIp);
    QCOMPARE(n1.srcPort, n2.srcPort);
    QCOMPARE(n1.dstPort, n2.dstPort);
}

void TestTcpReassembler::reassemblesData()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("Hello"));
    r.processPacket(1, d1);

    Packet d2 = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1006, 0x18, QByteArray("World"));
    r.processPacket(2, d2);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);

    QByteArray clientData = stream->clientData();
    QVERIFY(clientData.contains("Hello"));
    QVERIFY(clientData.contains("World"));
}

void TestTcpReassembler::identifiesClientServer()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QCOMPARE(stream->clientIp, QString("192.168.1.1"));
    QCOMPARE(stream->clientPort, static_cast<uint16_t>(5000));
    QCOMPARE(stream->serverIp, QString("10.0.0.1"));
    QCOMPARE(stream->serverPort, static_cast<uint16_t>(80));
}

void TestTcpReassembler::clearResetsState()
{
    TcpReassembler r;
    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);
    QCOMPARE(r.streamCount(), 1);

    r.clear();
    QCOMPARE(r.streamCount(), 0);
}

void TestTcpReassembler::streamForPacketLookup()
{
    TcpReassembler r;
    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(42, syn);

    const TcpStream *stream = r.streamForPacket(42);
    QVERIFY(stream != nullptr);
    QVERIFY(r.streamForPacket(99) == nullptr);
}

void TestTcpReassembler::streamIndexForUnknown()
{
    TcpReassembler r;
    QCOMPARE(r.streamIndexForPacket(0), -1);
    QCOMPARE(r.streamIndexForPacket(999), -1);
}

void TestTcpReassembler::outOfOrderReassembly()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet d2 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1006, 0x18, QByteArray("World"));
    r.processPacket(2, d2);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("Hello"));
    r.processPacket(1, d1);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QByteArray data = stream->clientData();
    QCOMPARE(data, QByteArray("HelloWorld"));
}

void TestTcpReassembler::duplicateSegments()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("Hello"));
    r.processPacket(1, d1);
    r.processPacket(2, d1);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QByteArray data = stream->clientData();
    QCOMPARE(data, QByteArray("Hello"));
}

void TestTcpReassembler::gapDetectionSmall()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("AAA"));
    r.processPacket(1, d1);

    Packet d2 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1014, 0x18, QByteArray("BBB"));
    r.processPacket(2, d2);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QByteArray data = stream->client.reassemble();
    QVERIFY(data.startsWith("AAA"));
    QVERIFY(data.endsWith("BBB"));
    QCOMPARE(data.size(), 3 + 10 + 3);
    QVERIFY(!stream->client.gaps.empty());
}

void TestTcpReassembler::gapDetectionLarge()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("AAA"));
    r.processPacket(1, d1);

    uint32_t largeGap = 100000;
    Packet d2 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001 + 3 + largeGap, 0x18, QByteArray("BBB"));
    r.processPacket(2, d2);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QByteArray data = stream->client.reassemble();
    QVERIFY(data.contains("AAA"));
    QVERIFY(data.contains("BBB"));
    QVERIFY(data.size() < 1000);
    QVERIFY(!stream->client.gaps.empty());
}

void TestTcpReassembler::bidirectionalData()
{
    TcpReassembler r;

    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn);

    Packet clientData = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1001, 0x18, QByteArray("Request"));
    r.processPacket(1, clientData);

    Packet serverData = makeParsedTcpPacket(
        10, 0, 0, 1, 192, 168, 1, 1,
        80, 5000, 2000, 0x18, QByteArray("Response"));
    r.processPacket(2, serverData);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QCOMPARE(stream->clientData(), QByteArray("Request"));
    QCOMPARE(stream->serverData(), QByteArray("Response"));
}

void TestTcpReassembler::sequenceWraparound()
{
    TcpReassembler r;

    uint32_t startSeq = 0xFFFFFFF0;
    Packet syn = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, startSeq, 0x02);
    r.processPacket(0, syn);

    Packet d1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, startSeq + 1, 0x18, QByteArray("Hello"));
    r.processPacket(1, d1);

    Packet d2 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, startSeq + 6, 0x18, QByteArray("World"));
    r.processPacket(2, d2);

    const TcpStream *stream = r.streamAt(0);
    QVERIFY(stream != nullptr);
    QByteArray data = stream->clientData();
    QVERIFY(data.contains("Hello"));
    QVERIFY(data.contains("World"));
}

void TestTcpReassembler::multipleStreams()
{
    TcpReassembler r;

    Packet syn1 = makeParsedTcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        5000, 80, 1000, 0x02);
    r.processPacket(0, syn1);

    Packet syn2 = makeParsedTcpPacket(
        192, 168, 1, 2, 10, 0, 0, 1,
        5001, 443, 2000, 0x02);
    r.processPacket(1, syn2);

    Packet syn3 = makeParsedTcpPacket(
        192, 168, 1, 3, 10, 0, 0, 2,
        5002, 8080, 3000, 0x02);
    r.processPacket(2, syn3);

    QCOMPARE(r.streamCount(), 3);

    QVERIFY(r.streamForPacket(0) != nullptr);
    QVERIFY(r.streamForPacket(1) != nullptr);
    QVERIFY(r.streamForPacket(2) != nullptr);

    QVERIFY(r.streamForPacket(0) != r.streamForPacket(1));
    QVERIFY(r.streamForPacket(1) != r.streamForPacket(2));
}
