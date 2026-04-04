#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QString>
#include <vector>
#include <QReadWriteLock>
#include "TcpReassembler.h"
#include "utils/Limits.h"

struct UdpDatagram {
    QByteArray payload;
    bool       fromClient;
    QDateTime  timestamp;
    int        storeIndex;
};

struct UdpStream {
    StreamKey  key;
    QString    clientIp, serverIp;
    uint16_t   clientPort = 0, serverPort = 0;
    QDateTime  startTime;
    std::vector<UdpDatagram> datagrams;
    std::vector<int> packetIndices;
    qint64 clientBytes = 0;
    qint64 serverBytes = 0;
};

class UdpTracker {
public:
    void processPacket(int storeIndex, const Packet &pkt);
    void clear();

    int streamCount() const;
    const UdpStream *streamForPacket(int storeIndex) const;
    const UdpStream *streamAt(int index) const;
    int streamIndexForPacket(int storeIndex) const;

private:
    void evictOldestStream();

    std::vector<UdpStream> m_streams;
    QHash<StreamKey, int>  m_streamIndex;
    QHash<int, int>        m_packetToStream;
    mutable QReadWriteLock m_lock;

    static constexpr int kMaxStreams = Limits::Stream::kMaxUdpStreams;
};
