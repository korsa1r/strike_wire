#include "IpTracker.h"

void IpTracker::processPacket(int storeIndex, const Packet &pkt) {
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

        IpConversation &conv = m_conversations.back();
        conv.key = key;
        conv.ipA = key.srcIp;
        conv.ipB = key.dstIp;
        conv.startTime = pkt.timestamp;
    } else {
        convIdx = it.value();
    }

    IpConversation &conv = m_conversations[convIdx];
    m_packetToConv[storeIndex] = convIdx;
    conv.packetIndices.push_back(storeIndex);

    uint8_t ipProto = 0;
    if (pkt.rawData.size() >= 20) {
        uint8_t ver = (static_cast<uint8_t>(pkt.rawData[0]) >> 4) & 0x0F;
        if (ver == 4 && pkt.rawData.size() >= 10)
            ipProto = static_cast<uint8_t>(pkt.rawData[9]);
        else if (ver == 6 && pkt.rawData.size() >= 7)
            ipProto = static_cast<uint8_t>(pkt.rawData[6]);
    }

    IpEntry entry;
    entry.ipProtocol = ipProto;
    entry.fromA = (pkt.srcIp == conv.ipA);
    entry.timestamp = pkt.timestamp;
    entry.storeIndex = storeIndex;
    entry.payload = pkt.rawData;
    if (entry.fromA) conv.bytesA += entry.payload.size();
    else conv.bytesB += entry.payload.size();
    conv.entries.push_back(std::move(entry));
}

void IpTracker::evictOldest() {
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

int IpTracker::conversationCount() const {
    QReadLocker locker(&m_lock);
    return static_cast<int>(m_conversations.size());
}

void IpTracker::clear() {
    QWriteLocker locker(&m_lock);
    m_conversations.clear();
    m_convIndex.clear();
    m_packetToConv.clear();
}

const IpConversation *IpTracker::conversationForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToConv.find(storeIndex);
    if (it == m_packetToConv.end()) return nullptr;
    int idx = it.value();
    if (idx < 0 || idx >= static_cast<int>(m_conversations.size())) return nullptr;
    return &m_conversations[idx];
}

const IpConversation *IpTracker::conversationAt(int index) const {
    QReadLocker locker(&m_lock);
    if (index < 0 || index >= static_cast<int>(m_conversations.size())) return nullptr;
    return &m_conversations[index];
}

int IpTracker::conversationIndexForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToConv.find(storeIndex);
    if (it == m_packetToConv.end()) return -1;
    return it.value();
}
