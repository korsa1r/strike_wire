#include "test_packet_store.h"
#include <QtTest>
#include "model/PacketStore.h"

void TestPacketStore::initiallyEmpty()
{
    PacketStore store;
    QCOMPARE(store.count(), 0);
    QCOMPARE(store.droppedCount(), 0);
}

void TestPacketStore::appendBatch()
{
    PacketStore store;
    std::vector<std::shared_ptr<Packet>> batch;
    batch.push_back(std::make_shared<Packet>());
    batch.push_back(std::make_shared<Packet>());
    batch.push_back(std::make_shared<Packet>());

    store.appendBatch(std::move(batch));
    QCOMPARE(store.count(), 3);
}

void TestPacketStore::appendMultipleBatches()
{
    PacketStore store;

    std::vector<std::shared_ptr<Packet>> b1;
    b1.push_back(std::make_shared<Packet>());
    b1.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(b1));

    std::vector<std::shared_ptr<Packet>> b2;
    b2.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(b2));

    QCOMPARE(store.count(), 3);
}

void TestPacketStore::packetAtValid()
{
    PacketStore store;
    auto pkt = std::make_shared<Packet>();
    pkt->srcIp = "1.2.3.4";

    std::vector<std::shared_ptr<Packet>> batch;
    batch.push_back(pkt);
    store.appendBatch(std::move(batch));

    auto result = store.packetAt(0);
    QVERIFY(result != nullptr);
    QCOMPARE(result->srcIp, QString("1.2.3.4"));
}

void TestPacketStore::packetAtOutOfRange()
{
    PacketStore store;
    QVERIFY(store.packetAt(0) == nullptr);
    QVERIFY(store.packetAt(-1) == nullptr);
    QVERIFY(store.packetAt(100) == nullptr);
}

void TestPacketStore::clear()
{
    PacketStore store;
    std::vector<std::shared_ptr<Packet>> batch;
    batch.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(batch));
    QCOMPARE(store.count(), 1);

    store.clear();
    QCOMPARE(store.count(), 0);
    QCOMPARE(store.droppedCount(), 0);
}

void TestPacketStore::overflow()
{
    PacketStore store;

    const int extra = 5;
    const int total = PacketStore::DEFAULT_MAX_PACKETS + extra;

    std::vector<std::shared_ptr<Packet>> batch;
    batch.reserve(total);
    for (int i = 0; i < total; ++i) {
        auto pkt = std::make_shared<Packet>();
        pkt->index = i;
        batch.push_back(std::move(pkt));
    }
    store.appendBatch(std::move(batch));

    QCOMPARE(store.count(), PacketStore::DEFAULT_MAX_PACKETS);
    QCOMPARE(store.droppedCount(), extra);

    auto first = store.packetAt(0);
    QVERIFY(first != nullptr);
    QCOMPARE(first->index, extra);
}

void TestPacketStore::configurableLimit()
{
    PacketStore store;
    store.setMaxPackets(50);

    std::vector<std::shared_ptr<Packet>> batch;
    batch.reserve(100);
    for (int i = 0; i < 100; ++i) {
        auto pkt = std::make_shared<Packet>();
        pkt->index = i;
        batch.push_back(std::move(pkt));
    }
    store.appendBatch(std::move(batch));

    QCOMPARE(store.count(), 50);
    QCOMPARE(store.droppedCount(), 50);

    auto first = store.packetAt(0);
    QVERIFY(first != nullptr);
    QCOMPARE(first->index, 50);
}

void TestPacketStore::strictCapNeverExceeded()
{
    PacketStore store;
    store.setMaxPackets(10);

    std::vector<std::shared_ptr<Packet>> batch;
    for (int i = 0; i < 25; ++i)
        batch.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(batch));

    QVERIFY(store.count() <= 10);
    QCOMPARE(store.count(), 10);
}

void TestPacketStore::changeLimitDownward()
{
    PacketStore store;
    store.setMaxPackets(100);

    std::vector<std::shared_ptr<Packet>> batch;
    for (int i = 0; i < 100; ++i) {
        auto pkt = std::make_shared<Packet>();
        pkt->index = i;
        batch.push_back(std::move(pkt));
    }
    store.appendBatch(std::move(batch));
    QCOMPARE(store.count(), 100);

    store.setMaxPackets(50);
    QCOMPARE(store.count(), 50);
    QCOMPARE(store.droppedCount(), 50);

    auto first = store.packetAt(0);
    QVERIFY(first != nullptr);
    QCOMPARE(first->index, 50);

    std::vector<std::shared_ptr<Packet>> batch2;
    batch2.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(batch2));
    QCOMPARE(store.count(), 50);
}

void TestPacketStore::changeLimitUpward()
{
    PacketStore store;
    store.setMaxPackets(50);

    std::vector<std::shared_ptr<Packet>> batch;
    for (int i = 0; i < 50; ++i)
        batch.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(batch));
    QCOMPARE(store.count(), 50);

    store.setMaxPackets(200);

    std::vector<std::shared_ptr<Packet>> batch2;
    for (int i = 0; i < 150; ++i)
        batch2.push_back(std::make_shared<Packet>());
    store.appendBatch(std::move(batch2));
    QCOMPARE(store.count(), 200);
    QCOMPARE(store.droppedCount(), 0);
}
