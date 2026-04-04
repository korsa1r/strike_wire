#include "test_sni_extractor.h"
#include <QtTest>
#include "tls/SniExtractor.h"

static QByteArray buildClientHello(const QByteArray &hostname)
{
    QByteArray result;

    QByteArray sniExt;
    sniExt.append('\x00');
    sniExt.append(static_cast<char>((hostname.size() >> 8) & 0xFF));
    sniExt.append(static_cast<char>(hostname.size() & 0xFF));
    sniExt.append(hostname);
    QByteArray sniListLen;
    sniListLen.append(static_cast<char>((sniExt.size() >> 8) & 0xFF));
    sniListLen.append(static_cast<char>(sniExt.size() & 0xFF));
    QByteArray sniData = sniListLen + sniExt;

    QByteArray extensions;
    extensions.append("\x00\x00", 2);
    extensions.append(static_cast<char>((sniData.size() >> 8) & 0xFF));
    extensions.append(static_cast<char>(sniData.size() & 0xFF));
    extensions.append(sniData);

    QByteArray clientHello;
    clientHello.append("\x03\x03", 2);
    clientHello.append(QByteArray(32, '\x00'));
    clientHello.append('\x00');
    clientHello.append("\x00\x02", 2);
    clientHello.append("\x00\x2F", 2);
    clientHello.append('\x01');
    clientHello.append('\x00');
    clientHello.append(static_cast<char>((extensions.size() >> 8) & 0xFF));
    clientHello.append(static_cast<char>(extensions.size() & 0xFF));
    clientHello.append(extensions);

    QByteArray handshake;
    handshake.append('\x01');
    handshake.append(static_cast<char>((clientHello.size() >> 16) & 0xFF));
    handshake.append(static_cast<char>((clientHello.size() >> 8) & 0xFF));
    handshake.append(static_cast<char>(clientHello.size() & 0xFF));
    handshake.append(clientHello);

    result.append('\x16');
    result.append("\x03\x01", 2);
    result.append(static_cast<char>((handshake.size() >> 8) & 0xFF));
    result.append(static_cast<char>(handshake.size() & 0xFF));
    result.append(handshake);

    return result;
}

void TestSniExtractor::validClientHello()
{
    QByteArray hello = buildClientHello("example.com");
    QString sni = SniExtractor::extractSni(hello.constData(), hello.size());
    QCOMPARE(sni, QString("example.com"));
}

void TestSniExtractor::tooShort()
{
    QByteArray data(3, '\x16');
    QString sni = SniExtractor::extractSni(data.constData(), data.size());
    QVERIFY(sni.isEmpty());
}

void TestSniExtractor::nonTlsData()
{
    QByteArray data(100, '\x00');
    QString sni = SniExtractor::extractSni(data.constData(), data.size());
    QVERIFY(sni.isEmpty());
}

void TestSniExtractor::noSniExtension()
{
    QByteArray clientHello;
    clientHello.append("\x03\x03", 2);
    clientHello.append(QByteArray(32, '\x00'));
    clientHello.append('\x00');
    clientHello.append("\x00\x02", 2);
    clientHello.append("\x00\x2F", 2);
    clientHello.append('\x01');
    clientHello.append('\x00');

    QByteArray handshake;
    handshake.append('\x01');
    handshake.append(static_cast<char>((clientHello.size() >> 16) & 0xFF));
    handshake.append(static_cast<char>((clientHello.size() >> 8) & 0xFF));
    handshake.append(static_cast<char>(clientHello.size() & 0xFF));
    handshake.append(clientHello);

    QByteArray record;
    record.append('\x16');
    record.append("\x03\x01", 2);
    record.append(static_cast<char>((handshake.size() >> 8) & 0xFF));
    record.append(static_cast<char>(handshake.size() & 0xFF));
    record.append(handshake);

    QString sni = SniExtractor::extractSni(record.constData(), record.size());
    QVERIFY(sni.isEmpty());
}
