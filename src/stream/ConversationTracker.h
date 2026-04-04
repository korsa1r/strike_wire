#pragma once

#include <QHash>
#include <QReadWriteLock>
#include <QString>
#include <vector>
#include "TcpReassembler.h"
#include "UdpTracker.h"
#include "IcmpTracker.h"
#include "IpTracker.h"

enum class ConvProto : uint8_t { Tcp, Udp, Icmp, Ip };

struct ConversationId {
    ConvProto protocol = ConvProto::Tcp;
    int       index    = -1;
};

inline bool operator==(const ConversationId &a, const ConversationId &b) {
    return a.protocol == b.protocol && a.index == b.index;
}

inline size_t qHash(const ConversationId &id, size_t seed = 0) {
    return qHash(static_cast<uint8_t>(id.protocol), seed) ^ qHash(id.index, seed + 0x9e3779b9);
}

class ConversationTracker {
public:
    void processPacket(int storeIndex, const Packet &pkt);
    void clear();

    ConversationId conversationForPacket(int storeIndex) const;
    std::vector<int> packetIndicesFor(ConversationId id) const;
    QString filterExprFor(ConversationId id) const;

    TcpReassembler       &tcp()       { return m_tcp; }
    const TcpReassembler &tcp() const { return m_tcp; }
    UdpTracker           &udp()       { return m_udp; }
    const UdpTracker     &udp() const { return m_udp; }
    IcmpTracker          &icmp()       { return m_icmp; }
    const IcmpTracker    &icmp() const { return m_icmp; }
    IpTracker            &ip()        { return m_ip; }
    const IpTracker      &ip()  const { return m_ip; }

private:
    TcpReassembler m_tcp;
    UdpTracker     m_udp;
    IcmpTracker    m_icmp;
    IpTracker      m_ip;
    QHash<int, ConversationId> m_packetToConv;
    mutable QReadWriteLock m_convLock;
};
