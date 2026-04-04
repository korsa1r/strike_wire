#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class UdpLayer : public ProtocolLayer {
public:
    uint16_t srcPort = 0, dstPort = 0, length = 0, checksum = 0;
    bool     checksumValid = false;

    QString name() const override { return QStringLiteral("UDP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace UdpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
