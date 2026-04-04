#include "test_http2_parser.h"
#include <QtTest>
#include "test_helpers.h"
#include "parsers/Http2Parser.h"
#include "model/Packet.h"
#include <cstring>

static QByteArray makeFrame(uint32_t payloadLen, uint8_t type, uint8_t flags,
                             uint32_t streamId, const QByteArray &payload = {}) {
    QByteArray frame(9, '\0');
    auto *d = reinterpret_cast<uint8_t *>(frame.data());
    d[0] = (payloadLen >> 16) & 0xFF;
    d[1] = (payloadLen >> 8) & 0xFF;
    d[2] = payloadLen & 0xFF;
    d[3] = type;
    d[4] = flags;
    d[5] = (streamId >> 24) & 0x7F;
    d[6] = (streamId >> 16) & 0xFF;
    d[7] = (streamId >> 8) & 0xFF;
    d[8] = streamId & 0xFF;
    frame.append(payload);
    return frame;
}

static QByteArray settingsFrame(int entries = 0) {
    QByteArray payload(entries * 6, '\0');
    return makeFrame(static_cast<uint32_t>(payload.size()), 4, 0, 0, payload);
}

static QByteArray preface() {
    return QByteArray("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);
}

void TestHttp2Parser::parseConnectionPreface() {
    QByteArray data = preface() + settingsFrame(0);
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 8080, 1000, 0x18, data);

    auto *raw = reinterpret_cast<const uint8_t *>(pkt.rawData.constData());
    size_t appOffset = 40;
    Http2Parser::parse(raw, pkt.rawData.size(), appOffset, pkt);

    QVERIFY(pkt.protocolFlags & Packet::kProtoHTTP);
    bool foundH2 = false;
    for (const auto &layer : pkt.layers) {
        if (auto *h2 = dynamic_cast<Http2Layer *>(layer.get())) {
            foundH2 = true;
            break;
        }
    }
    QVERIFY(foundH2);
}

void TestHttp2Parser::parseSettingsFrame() {
    QByteArray payload(12, '\0');
    auto *d = reinterpret_cast<uint8_t *>(payload.data());
    d[0] = 0; d[1] = 1;
    d[2] = 0; d[3] = 0; d[4] = 0x10; d[5] = 0x00;
    d[6] = 0; d[7] = 3;
    d[8] = 0; d[9] = 0; d[10] = 0; d[11] = 100;
    QByteArray frame = makeFrame(12, 4, 0, 0, payload);

    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 8080, 1000, 0x18, preface() + frame);

    auto *raw = reinterpret_cast<const uint8_t *>(pkt.rawData.constData());
    Http2Parser::parse(raw, pkt.rawData.size(), 40, pkt);

    bool found = false;
    for (const auto &layer : pkt.layers) {
        if (auto *h2 = dynamic_cast<Http2Layer *>(layer.get())) {
            if (h2->frameType == 4) {
                found = true;
                QCOMPARE(h2->payloadLength, static_cast<uint32_t>(12));
            }
        }
    }
    QVERIFY(found);
}

void TestHttp2Parser::parseDataFrame() {
    QByteArray payload = "Hello, HTTP/2!";
    QByteArray frame = makeFrame(static_cast<uint32_t>(payload.size()), 0, 0x01, 1, payload);

    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 8080, 1000, 0x18, preface() + settingsFrame(0) + frame);

    auto *raw = reinterpret_cast<const uint8_t *>(pkt.rawData.constData());
    Http2Parser::parse(raw, pkt.rawData.size(), 40, pkt);

    bool found = false;
    for (const auto &layer : pkt.layers) {
        if (auto *h2 = dynamic_cast<Http2Layer *>(layer.get())) {
            if (h2->frameType == 0 && h2->streamId == 1) {
                found = true;
                QCOMPARE(h2->payloadLength, static_cast<uint32_t>(payload.size()));
            }
        }
    }
    QVERIFY(found);
}

void TestHttp2Parser::parsePingFrame() {
    QByteArray payload(8, '\xAB');
    QByteArray frame = makeFrame(8, 6, 0, 0, payload);

    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 8080, 1000, 0x18, preface() + settingsFrame(0) + frame);

    auto *raw = reinterpret_cast<const uint8_t *>(pkt.rawData.constData());
    Http2Parser::parse(raw, pkt.rawData.size(), 40, pkt);

    bool found = false;
    for (const auto &layer : pkt.layers) {
        if (auto *h2 = dynamic_cast<Http2Layer *>(layer.get())) {
            if (h2->frameType == 6) {
                found = true;
                QCOMPARE(h2->payloadLength, static_cast<uint32_t>(8));
            }
        }
    }
    QVERIFY(found);
}

void TestHttp2Parser::rejectInvalidFrameType() {
    QByteArray frame = makeFrame(4, 15, 0, 1, QByteArray(4, '\0'));
    auto *raw = reinterpret_cast<const uint8_t *>(frame.constData());
    QVERIFY(!Http2Parser::looksLikeHttp2(raw, frame.size()));
}

void TestHttp2Parser::rejectOversizedFrame() {
    QByteArray frame = makeFrame(32768, 0, 0, 1, QByteArray(10, '\0'));
    auto *raw = reinterpret_cast<const uint8_t *>(frame.constData());
    QVERIFY(!Http2Parser::looksLikeHttp2(raw, frame.size()));
}

void TestHttp2Parser::parseMultipleFrames() {
    QByteArray frames = preface() + settingsFrame(0);
    QByteArray pingPayload(8, '\xCC');
    frames += makeFrame(8, 6, 0, 0, pingPayload);

    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 10, 0, 0, 1,
        54321, 8080, 1000, 0x18, frames);

    auto *raw = reinterpret_cast<const uint8_t *>(pkt.rawData.constData());
    Http2Parser::parse(raw, pkt.rawData.size(), 40, pkt);

    int h2Count = 0;
    for (const auto &layer : pkt.layers) {
        if (dynamic_cast<Http2Layer *>(layer.get()))
            ++h2Count;
    }
    QVERIFY(h2Count >= 2);
}

void TestHttp2Parser::looksLikeHttp2Detection() {
    {
        QByteArray data = preface();
        auto *raw = reinterpret_cast<const uint8_t *>(data.constData());
        QVERIFY(Http2Parser::looksLikeHttp2(raw, data.size()));
    }
    {
        QByteArray frame = settingsFrame(1);
        auto *raw = reinterpret_cast<const uint8_t *>(frame.constData());
        QVERIFY(Http2Parser::looksLikeHttp2(raw, frame.size()));
    }
    {
        QByteArray garbage(20, '\xFF');
        auto *raw = reinterpret_cast<const uint8_t *>(garbage.constData());
        QVERIFY(!Http2Parser::looksLikeHttp2(raw, garbage.size()));
    }
}
