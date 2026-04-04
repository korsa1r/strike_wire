#include "ConversationTracker.h"

void ConversationTracker::processPacket(int storeIndex, const Packet &pkt) {
    if (pkt.protocolFlags & Packet::kProtoTCP) {
        m_tcp.processPacket(storeIndex, pkt);
        int idx = m_tcp.streamIndexForPacket(storeIndex);
        if (idx >= 0) {
            QWriteLocker convLocker(&m_convLock);
            m_packetToConv[storeIndex] = {ConvProto::Tcp, idx};
        }
    } else if (pkt.protocolFlags & Packet::kProtoUDP) {
        m_udp.processPacket(storeIndex, pkt);
        int idx = m_udp.streamIndexForPacket(storeIndex);
        if (idx >= 0) {
            QWriteLocker convLocker(&m_convLock);
            m_packetToConv[storeIndex] = {ConvProto::Udp, idx};
        }
    } else if (pkt.protocolFlags & (Packet::kProtoICMP | Packet::kProtoICMPv6)) {
        m_icmp.processPacket(storeIndex, pkt);
        int idx = m_icmp.conversationIndexForPacket(storeIndex);
        if (idx >= 0) {
            QWriteLocker convLocker(&m_convLock);
            m_packetToConv[storeIndex] = {ConvProto::Icmp, idx};
        }
    } else if (!pkt.srcIp.isEmpty() && !pkt.dstIp.isEmpty()) {
        m_ip.processPacket(storeIndex, pkt);
        int idx = m_ip.conversationIndexForPacket(storeIndex);
        if (idx >= 0) {
            QWriteLocker convLocker(&m_convLock);
            m_packetToConv[storeIndex] = {ConvProto::Ip, idx};
        }
    }
}

void ConversationTracker::clear() {
    m_tcp.clear();
    m_udp.clear();
    m_icmp.clear();
    m_ip.clear();
    QWriteLocker convLocker(&m_convLock);
    m_packetToConv.clear();
}

ConversationId ConversationTracker::conversationForPacket(int storeIndex) const {
    QReadLocker convLocker(&m_convLock);
    auto it = m_packetToConv.find(storeIndex);
    if (it == m_packetToConv.end()) return {ConvProto::Tcp, -1};
    return it.value();
}

std::vector<int> ConversationTracker::packetIndicesFor(ConversationId id) const {
    if (id.index < 0) return {};
    switch (id.protocol) {
    case ConvProto::Tcp: {
        auto *s = m_tcp.streamAt(id.index);
        return s ? s->packetIndices : std::vector<int>{};
    }
    case ConvProto::Udp: {
        auto *s = m_udp.streamAt(id.index);
        return s ? s->packetIndices : std::vector<int>{};
    }
    case ConvProto::Icmp: {
        auto *c = m_icmp.conversationAt(id.index);
        return c ? c->packetIndices : std::vector<int>{};
    }
    case ConvProto::Ip: {
        auto *c = m_ip.conversationAt(id.index);
        return c ? c->packetIndices : std::vector<int>{};
    }
    }
    return {};
}

QString ConversationTracker::filterExprFor(ConversationId id) const {
    if (id.index < 0) return {};

    switch (id.protocol) {
    case ConvProto::Tcp: {
        auto *s = m_tcp.streamAt(id.index);
        if (!s) return {};
        return QString("(ip.src == %1 and tcp.srcport == %2 and ip.dst == %3 and tcp.dstport == %4) or "
                       "(ip.src == %3 and tcp.srcport == %4 and ip.dst == %1 and tcp.dstport == %2)")
            .arg(s->clientIp).arg(s->clientPort).arg(s->serverIp).arg(s->serverPort);
    }
    case ConvProto::Udp: {
        auto *s = m_udp.streamAt(id.index);
        if (!s) return {};
        return QString("(ip.src == %1 and udp.srcport == %2 and ip.dst == %3 and udp.dstport == %4) or "
                       "(ip.src == %3 and udp.srcport == %4 and ip.dst == %1 and udp.dstport == %2)")
            .arg(s->clientIp).arg(s->clientPort).arg(s->serverIp).arg(s->serverPort);
    }
    case ConvProto::Icmp: {
        auto *c = m_icmp.conversationAt(id.index);
        if (!c) return {};
        return QString("(ip.src == %1 and ip.dst == %2) or (ip.src == %2 and ip.dst == %1)")
            .arg(c->ipA, c->ipB);
    }
    case ConvProto::Ip: {
        auto *c = m_ip.conversationAt(id.index);
        if (!c) return {};
        return QString("(ip.src == %1 and ip.dst == %2) or (ip.src == %2 and ip.dst == %1)")
            .arg(c->ipA, c->ipB);
    }
    }
    return {};
}
