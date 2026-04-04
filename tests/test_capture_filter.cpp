#include "test_capture_filter.h"
#include "test_helpers.h"
#include "filter/CaptureFilter.h"
#include "parsers/ParserChain.h"
#include <QtTest>

using namespace TestHelpers;

void TestCaptureFilter::compileValidProtocol()
{
    CaptureFilter f;
    QVERIFY(f.compile("tcp"));
    QVERIFY(f.isValid());
    QVERIFY(f.compile("udp"));
    QVERIFY(f.compile("dns"));
    QVERIFY(f.compile("http"));
    QVERIFY(f.compile("icmp"));
    QVERIFY(f.compile("tls"));
}

void TestCaptureFilter::compileInvalidExpression()
{
    CaptureFilter f;
    QVERIFY(!f.compile("ip.src == =="));
    QVERIFY(!f.isValid());
    QVERIFY(!f.compile("ip.src >=<= 1.2.3.4"));
    QVERIFY(!f.compile("ip.src =="));
}

void TestCaptureFilter::matchProtocolFlag()
{
    CaptureFilter f;
    QVERIFY(f.compile("tcp"));

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.protocol = QStringLiteral("TCP");
    QVERIFY(f.matches(pkt));
}

void TestCaptureFilter::noMatchWrongProtocol()
{
    CaptureFilter f;
    QVERIFY(f.compile("udp"));

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.protocol = QStringLiteral("TCP");
    QVERIFY(!f.matches(pkt));
}

void TestCaptureFilter::matchIpSrc()
{
    CaptureFilter f;
    QVERIFY(f.compile("ip.src == 192.168.1.1"));

    auto data = makeIpv4TcpPacket(192,168,1,1, 10,0,0,1, 1234, 80, 1000, 0x02);
    Packet pkt;
    pkt.rawData = data;
    ParserChain parser;
    parser.parse(pkt);
    QVERIFY(f.matches(pkt));
}

void TestCaptureFilter::matchPortField()
{
    CaptureFilter f;
    QVERIFY(f.compile("tcp.dstport == 80"));

    auto data = makeIpv4TcpPacket(192,168,1,1, 10,0,0,1, 1234, 80, 1000, 0x02);
    Packet pkt;
    pkt.rawData = data;
    ParserChain parser;
    parser.parse(pkt);
    QVERIFY(f.matches(pkt));
}

void TestCaptureFilter::matchOrExpression()
{
    CaptureFilter f;
    QVERIFY(f.compile("tcp or udp"));

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.protocol = QStringLiteral("TCP");
    QVERIFY(f.matches(pkt));

    Packet pkt2;
    pkt2.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoUDP;
    pkt2.protocol = QStringLiteral("UDP");
    QVERIFY(f.matches(pkt2));
}

void TestCaptureFilter::matchAndExpression()
{
    CaptureFilter f;
    QVERIFY(f.compile("tcp and ip.src == 192.168.1.1"));

    auto data = makeIpv4TcpPacket(192,168,1,1, 10,0,0,1, 1234, 80, 1000, 0x02);
    Packet pkt;
    pkt.rawData = data;
    ParserChain parser;
    parser.parse(pkt);
    QVERIFY(f.matches(pkt));
}

void TestCaptureFilter::matchNotExpression()
{
    CaptureFilter f;
    QVERIFY(f.compile("not udp"));

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.protocol = QStringLiteral("TCP");
    QVERIFY(f.matches(pkt));

    Packet pkt2;
    pkt2.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoUDP;
    pkt2.protocol = QStringLiteral("UDP");
    QVERIFY(!f.matches(pkt2));
}

void TestCaptureFilter::emptyMatchesAll()
{
    CaptureFilter f;
    QVERIFY(f.compile(""));
    QVERIFY(f.isValid());

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    QVERIFY(f.matches(pkt));
}

void TestCaptureFilter::compileErrorSetsErrorString()
{
    CaptureFilter f;
    QVERIFY(!f.compile("invalid_garbage !! @@"));
    QVERIFY(!f.errorString().isEmpty());
}

void TestCaptureFilter::deeplyNestedExpression()
{
    CaptureFilter f;
    QVERIFY(f.compile("((tcp and ip.src == 1.2.3.4) or (udp and ip.dst == 5.6.7.8))"));
    QVERIFY(f.isValid());

    auto data1 = makeIpv4TcpPacket(1,2,3,4, 10,0,0,1, 1234, 80);
    Packet pkt1;
    pkt1.rawData = data1;
    ParserChain parser;
    parser.parse(pkt1);
    QVERIFY(f.matches(pkt1));

    auto data2 = makeIpv4UdpPacket(10,0,0,1, 5,6,7,8, 1234, 53);
    Packet pkt2;
    pkt2.rawData = data2;
    parser.parse(pkt2);
    QVERIFY(f.matches(pkt2));

    auto data3 = makeIpv4TcpPacket(10,0,0,1, 10,0,0,2, 1234, 80);
    Packet pkt3;
    pkt3.rawData = data3;
    parser.parse(pkt3);
    QVERIFY(!f.matches(pkt3));
}

void TestCaptureFilter::allPortOperators()
{
    auto makeTcpPkt = [](uint16_t dstPort) {
        Packet pkt;
        pkt.rawData = makeIpv4TcpPacket(1,2,3,4, 5,6,7,8, 1234, dstPort);
        ParserChain parser;
        parser.parse(pkt);
        return pkt;
    };

    {
        CaptureFilter f;
        QVERIFY(f.compile("tcp.dstport > 1024"));
        Packet pkt = makeTcpPkt(8080);
        QVERIFY(f.matches(pkt));
        Packet pkt2 = makeTcpPkt(80);
        QVERIFY(!f.matches(pkt2));
    }
    {
        CaptureFilter f;
        QVERIFY(f.compile("tcp.dstport < 100"));
        Packet pkt = makeTcpPkt(22);
        QVERIFY(f.matches(pkt));
        Packet pkt2 = makeTcpPkt(443);
        QVERIFY(!f.matches(pkt2));
    }
    {
        CaptureFilter f;
        QVERIFY(f.compile("tcp.dstport >= 443"));
        Packet pkt = makeTcpPkt(443);
        QVERIFY(f.matches(pkt));
        Packet pkt2 = makeTcpPkt(80);
        QVERIFY(!f.matches(pkt2));
    }
    {
        CaptureFilter f;
        QVERIFY(f.compile("tcp.dstport <= 80"));
        Packet pkt = makeTcpPkt(80);
        QVERIFY(f.matches(pkt));
        Packet pkt2 = makeTcpPkt(443);
        QVERIFY(!f.matches(pkt2));
    }
    {
        CaptureFilter f;
        QVERIFY(f.compile("tcp.dstport != 22"));
        Packet pkt = makeTcpPkt(80);
        QVERIFY(f.matches(pkt));
        Packet pkt2 = makeTcpPkt(22);
        QVERIFY(!f.matches(pkt2));
    }
}

void TestCaptureFilter::processContainsFilter()
{
    CaptureFilter f;
    QVERIFY(f.compile("process contains \"chrome\""));

    Packet pkt;
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.processName = "chrome.exe";
    QVERIFY(f.matches(pkt));

    Packet pkt2;
    pkt2.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt2.processName = "firefox.exe";
    QVERIFY(!f.matches(pkt2));
}
