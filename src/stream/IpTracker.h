#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QString>
#include <vector>
#include <QReadWriteLock>
#include "IcmpTracker.h"
#include "utils/Limits.h"

struct IpEntry {
    uint8_t    ipProtocol = 0;
    QByteArray payload;
    bool       fromA;
    QDateTime  timestamp;
    int        storeIndex;
};

struct IpConversation {
    IpConversationKey key;
    QString    ipA, ipB;
    QDateTime  startTime;
    std::vector<IpEntry> entries;
    std::vector<int> packetIndices;
    qint64 bytesA = 0;
    qint64 bytesB = 0;
};

class IpTracker {
public:
    void processPacket(int storeIndex, const Packet &pkt);
    void clear();

    int conversationCount() const;
    const IpConversation *conversationForPacket(int storeIndex) const;
    const IpConversation *conversationAt(int index) const;
    int conversationIndexForPacket(int storeIndex) const;

private:
    void evictOldest();

    std::vector<IpConversation> m_conversations;
    QHash<IpConversationKey, int> m_convIndex;
    QHash<int, int>               m_packetToConv;
    mutable QReadWriteLock        m_lock;

    static constexpr int kMaxConversations = Limits::Stream::kMaxIpConversations;
};
