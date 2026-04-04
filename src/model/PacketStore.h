#pragma once

#include <deque>
#include <memory>
#include <vector>
#include <QReadWriteLock>
#include "Packet.h"
#include "utils/Limits.h"

class PacketStore {
public:
    static constexpr int DEFAULT_MAX_PACKETS = Limits::Capture::kMaxPackets;

    void appendBatch(std::vector<std::shared_ptr<Packet>>&& packets);
    void clear();

    void setMaxPackets(int max);
    int maxPackets() const;

    std::shared_ptr<Packet> packetAt(int position) const;
    std::vector<std::shared_ptr<Packet>> readRange(int start, int end) const;
    int count() const;
    int droppedCount() const;

private:
    mutable QReadWriteLock m_lock;
    std::deque<std::shared_ptr<Packet>> m_packets;
    int m_maxPackets = DEFAULT_MAX_PACKETS;
    int m_droppedCount = 0;
};
