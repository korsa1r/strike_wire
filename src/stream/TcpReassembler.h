#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QString>
#include <deque>
#include <map>
#include <memory>
#include <vector>
#include <QReadWriteLock>
#include "model/Packet.h"
#include "utils/Limits.h"

struct StreamKey {
    QString  srcIp, dstIp;
    uint16_t srcPort = 0, dstPort = 0;

    StreamKey normalized() const;
    bool operator==(const StreamKey &o) const {
        return srcIp == o.srcIp && dstIp == o.dstIp &&
               srcPort == o.srcPort && dstPort == o.dstPort;
    }
};

inline size_t qHash(const StreamKey &k, size_t seed = 0) {
    size_t h = qHash(k.srcIp, seed);
    h = h * 31 + qHash(k.dstIp, seed);
    h = h * 31 + qHash(k.srcPort, seed);
    h = h * 31 + qHash(k.dstPort, seed);
    return h;
}

inline bool seqBefore(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) < 0;
}

static constexpr uint32_t kMaxBytesPerHalf = Limits::Stream::kMaxBytesPerHalfStream;

struct StreamSegment {
    uint32_t   seqNum;
    QByteArray payload;
    bool       fromClient;
    QDateTime  timestamp;
    int        storeIndex;
};

struct HalfStream {
    uint32_t initialSeq = 0;
    bool     seqInitialized = false;

    struct Gap {
        uint32_t offset;
        uint32_t length;
    };
    mutable std::vector<Gap> gaps;

    std::map<uint32_t, QByteArray> segments;

    QByteArray reassemble() const;
    uint32_t   totalBytes() const;
};

struct TcpStream {
    StreamKey  key;
    QString    clientIp, serverIp;
    uint16_t   clientPort = 0, serverPort = 0;
    HalfStream client;
    HalfStream server;
    QDateTime  startTime;

    std::vector<StreamSegment> orderedSegments;

    std::vector<int> packetIndices;

    QByteArray clientData() const { return client.reassemble(); }
    QByteArray serverData() const { return server.reassemble(); }
};

class TcpReassembler {
public:
    void processPacket(int storeIndex, const Packet &pkt);
    void clear();

    int streamCount() const;
    const TcpStream *streamForPacket(int storeIndex) const;
    const TcpStream *streamAt(int index) const;
    int streamIndexForPacket(int storeIndex) const;

private:
    void evictOldestStream();

    std::vector<TcpStream> m_streams;
    QHash<StreamKey, int>  m_streamIndex;
    QHash<int, int>        m_packetToStream;
    std::deque<int>        m_insertionOrder;
    mutable QReadWriteLock m_lock;

    static constexpr int kMaxStreams = Limits::Stream::kMaxTcpStreams;
};
