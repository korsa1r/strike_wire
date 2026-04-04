#include "UdpTracker.h"
#include "parsers/UdpParser.h"

void UdpTracker::processPacket(int storeIndex, const Packet &pkt) {
    if (!(pkt.protocolFlags & Packet::kProtoUDP))
        return;
    if (pkt.srcPort == 0 && pkt.dstPort == 0)
        return;

    QWriteLocker locker(&m_lock);

    StreamKey raw{pkt.srcIp, pkt.dstIp, pkt.srcPort, pkt.dstPort};
    StreamKey key = raw.normalized();

    auto it = m_streamIndex.find(key);
    int streamIdx;

    if (it == m_streamIndex.end()) {
        if (static_cast<int>(m_streams.size()) >= kMaxStreams)
            evictOldestStream();
        streamIdx = static_cast<int>(m_streams.size());
        m_streams.emplace_back();
        m_streamIndex[key] = streamIdx;

        UdpStream &stream = m_streams.back();
        stream.key = key;
        stream.startTime = pkt.timestamp;

        bool dstServer = Limits::isServerPort(pkt.dstPort);
        bool srcServer = Limits::isServerPort(pkt.srcPort);
        bool dstIsServer = (dstServer && !srcServer)
                        || (!dstServer && !srcServer && pkt.dstPort < pkt.srcPort)
                        || (dstServer && srcServer && pkt.dstPort < pkt.srcPort);
        if (dstIsServer) {
            stream.clientIp = pkt.srcIp;
            stream.clientPort = pkt.srcPort;
            stream.serverIp = pkt.dstIp;
            stream.serverPort = pkt.dstPort;
        } else {
            stream.clientIp = pkt.dstIp;
            stream.clientPort = pkt.dstPort;
            stream.serverIp = pkt.srcIp;
            stream.serverPort = pkt.srcPort;
        }
    } else {
        streamIdx = it.value();
    }

    UdpStream &stream = m_streams[streamIdx];
    m_packetToStream[storeIndex] = streamIdx;
    stream.packetIndices.push_back(storeIndex);

    const UdpLayer *udpLayer = nullptr;
    for (const auto &layer : pkt.layers) {
        if (auto *u = dynamic_cast<const UdpLayer *>(layer.get())) {
            udpLayer = u;
            break;
        }
    }

    int payloadOffset = 0;
    if (udpLayer)
        payloadOffset = static_cast<int>(udpLayer->m_headerOffset) + 8;
    else
        payloadOffset = pkt.rawData.size();

    int payloadLen = pkt.rawData.size() - payloadOffset;
    if (payloadLen > 0) {
        bool isClient = (pkt.srcIp == stream.clientIp && pkt.srcPort == stream.clientPort);
        UdpDatagram dg;
        dg.payload = pkt.rawData.mid(payloadOffset, payloadLen);
        dg.fromClient = isClient;
        dg.timestamp = pkt.timestamp;
        dg.storeIndex = storeIndex;
        if (isClient) stream.clientBytes += dg.payload.size();
        else stream.serverBytes += dg.payload.size();
        stream.datagrams.push_back(std::move(dg));
    }
}

void UdpTracker::evictOldestStream() {
    if (m_streams.empty()) return;

    int oldestIdx = 0;
    for (int i = 1; i < static_cast<int>(m_streams.size()); ++i) {
        if (m_streams[i].startTime < m_streams[oldestIdx].startTime)
            oldestIdx = i;
    }

    int lastIdx = static_cast<int>(m_streams.size()) - 1;

    m_streamIndex.remove(m_streams[oldestIdx].key);
    for (int pi : m_streams[oldestIdx].packetIndices)
        m_packetToStream.remove(pi);

    if (oldestIdx != lastIdx) {
        const StreamKey &lastKey = m_streams[lastIdx].key;
        m_streamIndex[lastKey] = oldestIdx;
        for (int pi : m_streams[lastIdx].packetIndices)
            m_packetToStream[pi] = oldestIdx;
        m_streams[oldestIdx] = std::move(m_streams[lastIdx]);
    }

    m_streams.pop_back();
}

int UdpTracker::streamCount() const {
    QReadLocker locker(&m_lock);
    return static_cast<int>(m_streams.size());
}

void UdpTracker::clear() {
    QWriteLocker locker(&m_lock);
    m_streams.clear();
    m_streamIndex.clear();
    m_packetToStream.clear();
}

const UdpStream *UdpTracker::streamForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToStream.find(storeIndex);
    if (it == m_packetToStream.end()) return nullptr;
    int idx = it.value();
    if (idx < 0 || idx >= static_cast<int>(m_streams.size())) return nullptr;
    return &m_streams[idx];
}

const UdpStream *UdpTracker::streamAt(int index) const {
    QReadLocker locker(&m_lock);
    if (index < 0 || index >= static_cast<int>(m_streams.size())) return nullptr;
    return &m_streams[index];
}

int UdpTracker::streamIndexForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToStream.find(storeIndex);
    if (it == m_packetToStream.end()) return -1;
    return it.value();
}
