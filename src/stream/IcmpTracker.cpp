#include "IcmpTracker.h"
#include "parsers/IcmpParser.h"

void IcmpTracker::processPacket(int storeIndex, const Packet &pkt) {
    if (!(pkt.protocolFlags & (Packet::kProtoICMP | Packet::kProtoICMPv6)))
        return;
    if (pkt.srcIp.isEmpty() || pkt.dstIp.isEmpty())
        return;

    QWriteLocker locker(&m_lock);

    IpConversationKey raw{pkt.srcIp, pkt.dstIp};
    IpConversationKey key = raw.normalized();

    auto it = m_convIndex.find(key);
    int convIdx;

    if (it == m_convIndex.end()) {
        if (static_cast<int>(m_conversations.size()) >= kMaxConversations)
            evictOldest();
        convIdx = static_cast<int>(m_conversations.size());
        m_conversations.emplace_back();
        m_convIndex[key] = convIdx;

        IcmpConversation &conv = m_conversations.back();
        conv.key = key;
        conv.ipA = key.srcIp;
        conv.ipB = key.dstIp;
        conv.startTime = pkt.timestamp;
    } else {
        convIdx = it.value();
    }

    IcmpConversation &conv = m_conversations[convIdx];
    m_packetToConv[storeIndex] = convIdx;
    conv.packetIndices.push_back(storeIndex);

    const IcmpLayer *icmpLayer = nullptr;
    for (const auto &layer : pkt.layers) {
        if (auto *ic = dynamic_cast<const IcmpLayer *>(layer.get())) {
            icmpLayer = ic;
            break;
        }
    }

    IcmpEntry entry;
    entry.fromA = (pkt.srcIp == conv.ipA);
    entry.timestamp = pkt.timestamp;
    entry.storeIndex = storeIndex;
    if (icmpLayer) {
        entry.type = icmpLayer->type;
        entry.code = icmpLayer->code;
        int hdrEnd = static_cast<int>(icmpLayer->m_headerOffset + icmpLayer->m_headerLength);
        if (hdrEnd < pkt.rawData.size())
            entry.payload = pkt.rawData.mid(hdrEnd);
    }
    if (entry.fromA) conv.bytesA += entry.payload.size();
    else conv.bytesB += entry.payload.size();
    conv.entries.push_back(std::move(entry));
}

void IcmpTracker::evictOldest() {
    if (m_conversations.empty()) return;

    int oldestIdx = 0;
    for (int i = 1; i < static_cast<int>(m_conversations.size()); ++i) {
        if (m_conversations[i].startTime < m_conversations[oldestIdx].startTime)
            oldestIdx = i;
    }

    int lastIdx = static_cast<int>(m_conversations.size()) - 1;

    m_convIndex.remove(m_conversations[oldestIdx].key);
    for (int pi : m_conversations[oldestIdx].packetIndices)
        m_packetToConv.remove(pi);

    if (oldestIdx != lastIdx) {
        const IpConversationKey &lastKey = m_conversations[lastIdx].key;
        m_convIndex[lastKey] = oldestIdx;
        for (int pi : m_conversations[lastIdx].packetIndices)
            m_packetToConv[pi] = oldestIdx;
        m_conversations[oldestIdx] = std::move(m_conversations[lastIdx]);
    }

    m_conversations.pop_back();
}

int IcmpTracker::conversationCount() const {
    QReadLocker locker(&m_lock);
    return static_cast<int>(m_conversations.size());
}

void IcmpTracker::clear() {
    QWriteLocker locker(&m_lock);
    m_conversations.clear();
    m_convIndex.clear();
    m_packetToConv.clear();
}

const IcmpConversation *IcmpTracker::conversationForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToConv.find(storeIndex);
    if (it == m_packetToConv.end()) return nullptr;
    int idx = it.value();
    if (idx < 0 || idx >= static_cast<int>(m_conversations.size())) return nullptr;
    return &m_conversations[idx];
}

const IcmpConversation *IcmpTracker::conversationAt(int index) const {
    QReadLocker locker(&m_lock);
    if (index < 0 || index >= static_cast<int>(m_conversations.size())) return nullptr;
    return &m_conversations[index];
}

int IcmpTracker::conversationIndexForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToConv.find(storeIndex);
    if (it == m_packetToConv.end()) return -1;
    return it.value();
}
