#include "test_http_parser.h"
#include <QtTest>
#include "test_helpers.h"
#include "parsers/ParserChain.h"
#include "parsers/HttpParser.h"

static Packet parseHttp(const QByteArray &httpPayload, uint16_t dstPort = 80) {
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1, 93, 184, 216, 34,
        54321, dstPort, 1000, 0x18, httpPayload);
    chain.parse(pkt);
    return pkt;
}

static HttpLayer *httpLayer(Packet &pkt) {
    for (auto &layer : pkt.layers) {
        if (auto *http = dynamic_cast<HttpLayer *>(layer.get()))
            return http;
    }
    return nullptr;
}

void TestHttpParser::parseGetRequest() {
    QByteArray payload = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
    Packet pkt = parseHttp(payload);

    QVERIFY(pkt.protocolFlags & Packet::kProtoHTTP);
    QVERIFY(pkt.layers.size() >= 3);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(http->isRequest);
    QCOMPARE(http->requestLine, QString("GET /index.html HTTP/1.1"));
    QCOMPARE(http->headers.size(), 2);
    QCOMPARE(http->headers[0].first, QString("Host"));
    QCOMPARE(http->headers[0].second, QString("example.com"));
}

void TestHttpParser::parsePostWithContentLength() {
    QByteArray payload = "POST /data HTTP/1.1\r\nContent-Length: 5\r\n\r\nHello";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(http->isRequest);
    QCOMPARE(http->contentLength, static_cast<qulonglong>(5));
    QCOMPARE(http->m_headerLength, static_cast<size_t>(payload.size()));
}

void TestHttpParser::parseHttpResponse() {
    QByteArray payload = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(!http->isRequest);
    QCOMPARE(http->requestLine, QString("HTTP/1.1 200 OK"));
    QCOMPARE(http->httpVersion, QString("1.1"));
    QCOMPARE(http->contentLength, static_cast<qulonglong>(2));
}

void TestHttpParser::parseChunkedResponse() {
    QByteArray payload = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                         "5\r\nHello\r\n"
                         "6\r\n World\r\n"
                         "0\r\n\r\n";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(http->isChunked);
    QCOMPARE(http->m_headerLength, static_cast<size_t>(payload.size()));
}

void TestHttpParser::parseAllMethods() {
    QStringList methods = {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
        "CONNECT", "TRACE", "COPY", "MOVE", "LOCK", "UNLOCK",
        "MKCOL", "PROPFIND", "PROPPATCH"
    };

    for (const auto &method : methods) {
        QByteArray payload = (method + " / HTTP/1.1\r\n\r\n").toLatin1();
        Packet pkt = parseHttp(payload);

        auto *http = httpLayer(pkt);
        QVERIFY2(http != nullptr,
                 qPrintable(QString("Method %1 not detected as HTTP").arg(method)));
        QVERIFY(http->isRequest);
    }
}

void TestHttpParser::rejectBinaryGarbage() {
    QByteArray payload(64, '\xDE');
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http == nullptr);
}

void TestHttpParser::rejectTruncatedHeaders() {
    QByteArray payload = "GET / HTTP/1.1\r\nHost: example.com";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(http->isRequest);
    QVERIFY(http->headers.size() >= 1);
}

void TestHttpParser::longRequestLine() {
    QString longPath(7000, 'a');
    QByteArray valid = ("GET /" + longPath + " HTTP/1.1\r\n\r\n").toLatin1();
    Packet pkt1 = parseHttp(valid);
    QVERIFY(httpLayer(pkt1) != nullptr);

    QString tooLong(9000, 'a');
    QByteArray invalid = ("GET /" + tooLong + " HTTP/1.1\r\n\r\n").toLatin1();
    Packet pkt2 = parseHttp(invalid);
    QVERIFY(httpLayer(pkt2) == nullptr);
}

void TestHttpParser::manyHeaders() {
    QByteArray payload = "GET / HTTP/1.1\r\n";
    for (int i = 0; i < 250; ++i)
        payload += "X-Header-" + QByteArray::number(i) + ": value\r\n";
    payload += "\r\n";

    Packet pkt = parseHttp(payload);
    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QCOMPARE(http->headers.size(), 200);
}

void TestHttpParser::headerContinuationLine() {
    QByteArray payload = "GET / HTTP/1.1\r\n"
                         "X-Long: value1\r\n"
                         "  continued\r\n"
                         "\r\n";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QCOMPARE(http->headers.size(), 1);
    QVERIFY(http->headers[0].second.contains("value1"));
    QVERIFY(http->headers[0].second.contains("continued"));
}

void TestHttpParser::contentLengthOverflow() {
    QByteArray payload = "GET / HTTP/1.1\r\n"
                         "Content-Length: 99999999999999999\r\n"
                         "\r\n"
                         "small";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(http->m_headerLength <= static_cast<size_t>(payload.size()));
}

void TestHttpParser::emptyBody() {
    QByteArray payload = "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QCOMPARE(http->contentLength, static_cast<qulonglong>(0));
    QCOMPARE(http->m_headerLength, static_cast<size_t>(payload.size()));
}

void TestHttpParser::httpVersionExtraction() {
    {
        Packet pkt = parseHttp("GET / HTTP/1.0\r\n\r\n");
        auto *http = httpLayer(pkt);
        QVERIFY(http != nullptr);
        QCOMPARE(http->httpVersion, QString("1.0"));
    }
    {
        Packet pkt = parseHttp("GET / HTTP/1.1\r\n\r\n");
        auto *http = httpLayer(pkt);
        QVERIFY(http != nullptr);
        QCOMPARE(http->httpVersion, QString("1.1"));
    }
    {
        Packet pkt = parseHttp("HTTP/1.1 200 OK\r\n\r\n");
        auto *http = httpLayer(pkt);
        QVERIFY(http != nullptr);
        QCOMPARE(http->httpVersion, QString("1.1"));
    }
}

void TestHttpParser::responseNoBody() {
    QByteArray payload = "HTTP/1.1 204 No Content\r\n\r\n";
    Packet pkt = parseHttp(payload);

    auto *http = httpLayer(pkt);
    QVERIFY(http != nullptr);
    QVERIFY(!http->isRequest);
    QCOMPARE(http->contentLength, static_cast<qulonglong>(0));
}
