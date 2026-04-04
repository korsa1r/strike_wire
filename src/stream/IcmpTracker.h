#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QString>
#include <vector>
#include <QReadWriteLock>
#include "model/Packet.h"
#include "utils/Limits.h"

struct IpConversationKey {
    QString srcIp, dstIp;

    IpConversationKey normalized() const {
        if (srcIp < dstIp) return *this;
        return {dstIp, srcIp};
    }

    bool operator==(const IpConversationKey &o) const {
        return srcIp == o.srcIp && dstIp == o.dstIp;
    }
};

inline size_t qHash(const IpConversationKey &k, size_t seed = 0) {
    size_t h = qHash(k.srcIp, seed);
    h = h * 31 + qHash(k.dstIp, seed);
    return h;
}

struct IcmpEntry {
    uint8_t    type = 0, code = 0;
    QByteArray payload;
    bool       fromA;
    QDateTime  timestamp;
    int        storeIndex;
};

struct IcmpConversation {
    IpConversationKey key;
    QString    ipA, ipB;
    QDateTime  startTime;
    std::vector<IcmpEntry> entries;
    std::vector<int> packetIndices;
    qint64 bytesA = 0;
    qint64 bytesB = 0;
};

class IcmpTracker {
public:
    void processPacket(int storeIndex, const Packet &pkt);
    void clear();

    int conversationCount() const;
    const IcmpConversation *conversationForPacket(int storeIndex) const;
    const IcmpConversation *conversationAt(int index) const;
    int conversationIndexForPacket(int storeIndex) const;

private:
    void evictOldest();

    std::vector<IcmpConversation> m_conversations;
    QHash<IpConversationKey, int> m_convIndex;
    QHash<int, int>               m_packetToConv;
    mutable QReadWriteLock        m_lock;

    static constexpr int kMaxConversations = Limits::Stream::kMaxIcmpConversations;
};
