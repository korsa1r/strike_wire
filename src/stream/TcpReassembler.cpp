#include "TcpReassembler.h"
#include "parsers/TcpParser.h"
#include <algorithm>
#include <cstring>

StreamKey StreamKey::normalized() const {
    if (srcIp < dstIp || (srcIp == dstIp && srcPort <= dstPort))
        return *this;
    return {dstIp, srcIp, dstPort, srcPort};
}

QByteArray HalfStream::reassemble() const {
    if (segments.empty()) return {};

    gaps.clear();
    QByteArray result;
    uint32_t nextExpected = 0;

    for (const auto &[relSeq, payload] : segments) {
        if (payload.isEmpty()) continue;
        if (relSeq > kMaxBytesPerHalf) continue;

        uint32_t segEnd = relSeq + static_cast<uint32_t>(payload.size());

        if (relSeq <= nextExpected) {
            if (segEnd > nextExpected) {
                int skip = static_cast<int>(nextExpected - relSeq);
                result.append(payload.mid(skip));
                nextExpected = segEnd;
            }
        } else {
            uint32_t gapSize = relSeq - nextExpected;
            if (gapSize > 0) {
                gaps.push_back({static_cast<uint32_t>(result.size()), gapSize});
                if (gapSize < Limits::Stream::kMaxGapZeroPad)
                    result.append(QByteArray(static_cast<int>(gapSize), '\0'));
            }
            result.append(payload);
            nextExpected = segEnd;
        }
    }

    return result;
}

uint32_t HalfStream::totalBytes() const {
    uint32_t total = 0;
    for (const auto &[seq, payload] : segments)
        total += static_cast<uint32_t>(payload.size());
    return total;
}

void TcpReassembler::processPacket(int storeIndex, const Packet &pkt) {
    if (!(pkt.protocolFlags & Packet::kProtoTCP))
        return;

    const TcpLayer *tcpLayer = nullptr;
    for (const auto &layer : pkt.layers) {
        if (auto *tcp = dynamic_cast<const TcpLayer *>(layer.get())) {
            tcpLayer = tcp;
            break;
        }
    }
    if (!tcpLayer) return;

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
        m_insertionOrder.push_back(streamIdx);

        TcpStream &stream = m_streams.back();
        stream.key = key;
        stream.startTime = pkt.timestamp;

        if (tcpLayer->syn && !tcpLayer->ack) {
            stream.clientIp = pkt.srcIp;
            stream.clientPort = pkt.srcPort;
            stream.serverIp = pkt.dstIp;
            stream.serverPort = pkt.dstPort;
        } else {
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
        }
    } else {
        streamIdx = it.value();
    }

    TcpStream &stream = m_streams[streamIdx];
    m_packetToStream[storeIndex] = streamIdx;
    stream.packetIndices.push_back(storeIndex);

    if (tcpLayer->syn && !tcpLayer->ack) {
        stream.clientIp = pkt.srcIp;
        stream.clientPort = pkt.srcPort;
        stream.serverIp = pkt.dstIp;
        stream.serverPort = pkt.dstPort;
    }

    bool isClient = (pkt.srcIp == stream.clientIp && pkt.srcPort == stream.clientPort);
    HalfStream &half = isClient ? stream.client : stream.server;

    if (!half.seqInitialized) {
        half.initialSeq = tcpLayer->seqNum;
        if (tcpLayer->syn) half.initialSeq++;
        half.seqInitialized = true;
    }

    int tcpHeaderSize = tcpLayer->dataOffset * 4;
    int headerOffset = tcpLayer->m_headerOffset;
    int payloadOffset = headerOffset + tcpHeaderSize;
    int payloadLen = pkt.rawData.size() - payloadOffset;

    if (payloadLen > 0 && !tcpLayer->syn) {
        QByteArray payload = pkt.rawData.mid(payloadOffset, payloadLen);

        if (half.totalBytes() + static_cast<uint32_t>(payload.size()) > kMaxBytesPerHalf)
            return;

        uint32_t relSeq = tcpLayer->seqNum - half.initialSeq;

        if (seqBefore(tcpLayer->seqNum, half.initialSeq) && relSeq > kMaxBytesPerHalf)
            return;

        auto segIt = half.segments.find(relSeq);
        if (segIt == half.segments.end() || payload.size() > segIt->second.size()) {
            half.segments[relSeq] = payload;

            if (static_cast<int>(stream.orderedSegments.size()) >= Limits::Stream::kMaxSegmentsPerStream)
                return;

            StreamSegment seg;
            seg.seqNum = tcpLayer->seqNum;
            seg.payload = payload;
            seg.fromClient = isClient;
            seg.timestamp = pkt.timestamp;
            seg.storeIndex = storeIndex;
            stream.orderedSegments.push_back(std::move(seg));
        }
    }
}

void TcpReassembler::evictOldestStream() {
    if (m_streams.empty()) return;

    int oldestIdx = -1;
    while (!m_insertionOrder.empty()) {
        int candidate = m_insertionOrder.front();
        m_insertionOrder.pop_front();
        if (candidate < static_cast<int>(m_streams.size()) &&
            m_streamIndex.contains(m_streams[candidate].key) &&
            m_streamIndex[m_streams[candidate].key] == candidate) {
            oldestIdx = candidate;
            break;
        }
    }

    if (oldestIdx < 0) {
        auto it = std::min_element(m_streams.begin(), m_streams.end(),
            [](const TcpStream &a, const TcpStream &b) { return a.startTime < b.startTime; });
        oldestIdx = static_cast<int>(it - m_streams.begin());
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

        std::replace(m_insertionOrder.begin(), m_insertionOrder.end(), lastIdx, oldestIdx);
    }

    m_streams.pop_back();
}

int TcpReassembler::streamCount() const {
    QReadLocker locker(&m_lock);
    return static_cast<int>(m_streams.size());
}

void TcpReassembler::clear() {
    QWriteLocker locker(&m_lock);
    m_streams.clear();
    m_streamIndex.clear();
    m_packetToStream.clear();
    m_insertionOrder.clear();
}

const TcpStream *TcpReassembler::streamForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToStream.find(storeIndex);
    if (it == m_packetToStream.end()) return nullptr;
    int idx = it.value();
    if (idx < 0 || idx >= static_cast<int>(m_streams.size())) return nullptr;
    return &m_streams[idx];
}

const TcpStream *TcpReassembler::streamAt(int index) const {
    QReadLocker locker(&m_lock);
    if (index < 0 || index >= static_cast<int>(m_streams.size())) return nullptr;
    return &m_streams[index];
}

int TcpReassembler::streamIndexForPacket(int storeIndex) const {
    QReadLocker locker(&m_lock);
    auto it = m_packetToStream.find(storeIndex);
    if (it == m_packetToStream.end()) return -1;
    return it.value();
}
