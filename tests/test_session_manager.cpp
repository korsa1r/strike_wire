#include "test_session_manager.h"
#include "session/SessionManager.h"
#include "test_helpers.h"
#include <QtTest>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

using namespace TestHelpers;

void TestSessionManager::roundTrip()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    SessionData data;
    data.version = 1;
    data.timestamp = QStringLiteral("2025-01-01_12-00-00");
    data.packetCount = 2;
    data.selectedPacketIndex = 0;
    data.currentTab = 1;
    data.captureMode = QStringLiteral("sniff");
    data.tabOrder = {0, 1, 2, 3, 4, 5};

    auto pkt1 = std::make_shared<Packet>();
    pkt1->rawData = makeIpv4TcpPacket(10,0,0,1, 10,0,0,2, 1000, 80, 100, 0x02, QByteArrayLiteral("GET"));
    auto pkt2 = std::make_shared<Packet>();
    pkt2->rawData = makeIpv4TcpPacket(10,0,0,2, 10,0,0,1, 80, 1000, 200, 0x10, QByteArrayLiteral("HTTP/1.1"));
    data.packets = {pkt1, pkt2};

    QString sessionPath = tmpDir.path() + "/test_session";
    QString savedPath = SessionManager::saveSessionTo(data, sessionPath);
    QVERIFY(!savedPath.isEmpty());

    SessionData loaded;
    QString error;
    QVERIFY(SessionManager::loadSession(sessionPath, loaded, error));
    QCOMPARE(loaded.version, 1);
    QCOMPARE(loaded.currentTab, 1);
    QCOMPARE(loaded.captureMode, QStringLiteral("sniff"));
    QCOMPARE(static_cast<int>(loaded.packets.size()), 2);
}

void TestSessionManager::loadCorruptJson()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    QFile f(tmpDir.path() + "/session.json");
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("{{{not json at all!!");
    f.close();

    SessionData out;
    QString error;
    QVERIFY(!SessionManager::loadSession(tmpDir.path(), out, error));
    QVERIFY(error.contains("Invalid JSON"));
}

void TestSessionManager::loadMissingSessionJson()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    SessionData out;
    QString error;
    QVERIFY(!SessionManager::loadSession(tmpDir.path(), out, error));
    QVERIFY(error.contains("Cannot open"));
}

void TestSessionManager::loadOutOfRangeValues()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    QFile f(tmpDir.path() + "/session.json");
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(R"({
        "version": 1,
        "packetCount": -50,
        "selectedPacketIndex": -100,
        "currentTab": 99,
        "captureMode": "bogus"
    })");
    f.close();

    SessionData out;
    QString error;
    QVERIFY(SessionManager::loadSession(tmpDir.path(), out, error));
    QCOMPARE(out.packetCount, 0);
    QCOMPARE(out.selectedPacketIndex, -1);
    QCOMPARE(out.currentTab, 5);
    QCOMPARE(out.captureMode, QStringLiteral("sniff"));
}

void TestSessionManager::loadUnsupportedVersion()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    QFile f(tmpDir.path() + "/session.json");
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(R"({"version": 99})");
    f.close();

    SessionData out;
    QString error;
    QVERIFY(!SessionManager::loadSession(tmpDir.path(), out, error));
    QVERIFY(error.contains("Unsupported session version"));
}
