#include "PacketStore.h"

void PacketStore::appendBatch(std::vector<std::shared_ptr<Packet>>&& packets) {
    QWriteLocker lock(&m_lock);
    int incoming = static_cast<int>(packets.size());
    if (incoming == 0) return;

    int cap = m_maxPackets;
    int currentSize = static_cast<int>(m_packets.size());

    if (incoming >= cap) {
        int toDrop = currentSize + incoming - cap;
        m_droppedCount += toDrop;
        m_packets.clear();
        auto start = packets.begin() + (incoming - cap);
        m_packets.insert(m_packets.end(),
                         std::make_move_iterator(start),
                         std::make_move_iterator(packets.end()));
        return;
    }

    int space = cap - currentSize;
    if (incoming > space) {
        int evict = incoming - space;
        m_packets.erase(m_packets.begin(), m_packets.begin() + evict);
        m_droppedCount += evict;
    }

    m_packets.insert(m_packets.end(),
                     std::make_move_iterator(packets.begin()),
                     std::make_move_iterator(packets.end()));
}

void PacketStore::clear() {
    QWriteLocker lock(&m_lock);
    m_packets.clear();
    m_droppedCount = 0;
}

void PacketStore::setMaxPackets(int max) {
    QWriteLocker lock(&m_lock);
    m_maxPackets = qMax(1, max);
    int excess = static_cast<int>(m_packets.size()) - m_maxPackets;
    if (excess > 0) {
        m_packets.erase(m_packets.begin(), m_packets.begin() + excess);
        m_droppedCount += excess;
    }
}

int PacketStore::maxPackets() const {
    QReadLocker lock(&m_lock);
    return m_maxPackets;
}

std::shared_ptr<Packet> PacketStore::packetAt(int position) const {
    QReadLocker lock(&m_lock);
    if (position < 0 || position >= static_cast<int>(m_packets.size()))
        return nullptr;
    return m_packets[position];
}

std::vector<std::shared_ptr<Packet>> PacketStore::readRange(int start, int end) const {
    QReadLocker lock(&m_lock);
    std::vector<std::shared_ptr<Packet>> result;
    int sz = static_cast<int>(m_packets.size());
    if (start < 0) start = 0;
    if (end > sz) end = sz;
    if (start >= end) return result;
    result.reserve(end - start);
    for (int i = start; i < end; ++i)
        result.push_back(m_packets[i]);
    return result;
}

int PacketStore::count() const {
    QReadLocker lock(&m_lock);
    return static_cast<int>(m_packets.size());
}

int PacketStore::droppedCount() const {
    QReadLocker lock(&m_lock);
    return m_droppedCount;
}
