#include "test_pcap_file.h"
#include <QtTest>
#include <QTemporaryDir>
#include "pcap/PcapFile.h"
#include "test_helpers.h"
#include <windivert.h>

void TestPcapFile::writeAndReadBack()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    QString path = tmpDir.path() + "/test.pcap";

    std::vector<std::shared_ptr<Packet>> packets;
    for (int i = 0; i < 3; ++i) {
        auto pkt = std::make_shared<Packet>();
        pkt->rawData = TestHelpers::makeIpv4TcpPacket(
            192, 168, 1, static_cast<uint8_t>(i + 1),
            10, 0, 0, 1, 1234 + i, 80);
        pkt->timestamp = QDateTime(QDate(2025, 1, 1), QTime(12, 0, i), Qt::UTC);
        packets.push_back(pkt);
    }

    QString error;
    QVERIFY(PcapFile::writeClassicPcap(path, packets, error));
    QVERIFY(error.isEmpty());

    std::vector<std::shared_ptr<Packet>> readPackets;
    QVERIFY(PcapFile::readFile(path, readPackets, error));
    QVERIFY(error.isEmpty());
    QCOMPARE(static_cast<int>(readPackets.size()), 3);

    for (int i = 0; i < 3; ++i) {
        QByteArray expected = packets[i]->rawData;
        WinDivertHelperCalcChecksums(
            reinterpret_cast<uint8_t *>(expected.data()),
            static_cast<UINT>(expected.size()), nullptr, 0);
        QCOMPARE(readPackets[i]->rawData, expected);
    }

    for (int i = 0; i < 3; ++i) {
        qint64 diff = qAbs(readPackets[i]->timestamp.toMSecsSinceEpoch()
                          - packets[i]->timestamp.toMSecsSinceEpoch());
        QVERIFY2(diff < 1000, qPrintable(QString("Timestamp diff %1ms").arg(diff)));
    }
}

void TestPcapFile::readNonExistent()
{
    std::vector<std::shared_ptr<Packet>> packets;
    QString error;
    QVERIFY(!PcapFile::readFile("/nonexistent/path/test.pcap", packets, error));
    QVERIFY(!error.isEmpty());
}

void TestPcapFile::readTruncated()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());
    QString path = tmpDir.path() + "/truncated.pcap";

    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("\xD4\xC3", 2);
    f.close();

    std::vector<std::shared_ptr<Packet>> packets;
    QString error;
    QVERIFY(!PcapFile::readFile(path, packets, error));
    QVERIFY(!error.isEmpty());
}

void TestPcapFile::writeEmptyList()
{
    QTemporaryDir tmpDir;
    QVERIFY(tmpDir.isValid());

    QString path = tmpDir.path() + "/empty.pcap";
    std::vector<std::shared_ptr<Packet>> packets;

    QString error;
    QVERIFY(PcapFile::writeClassicPcap(path, packets, error));

    std::vector<std::shared_ptr<Packet>> readPackets;
    QVERIFY(PcapFile::readFile(path, readPackets, error));
    QCOMPARE(static_cast<int>(readPackets.size()), 0);
}
