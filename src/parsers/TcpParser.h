#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class TcpLayer : public ProtocolLayer {
public:
    uint16_t srcPort = 0, dstPort = 0, window = 0, checksum = 0, urgPtr = 0;
    uint32_t seqNum = 0, ackNum = 0;
    uint8_t  dataOffset = 0;
    bool     fin = false, syn = false, rst = false, psh = false, ack = false, urg = false;
    bool     checksumValid = false;

    uint16_t mss = 0;
    uint8_t  windowScale = 0;
    bool     sackPermitted = false;
    uint32_t tsVal = 0, tsEcr = 0;
    QList<ProtocolField> optionFields;

    QString name() const override { return QStringLiteral("TCP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;

    static QString formatFlags(bool fin, bool syn, bool rst, bool psh, bool ack, bool urg);
};

namespace TcpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
