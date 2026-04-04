#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class IcmpLayer : public ProtocolLayer {
public:
    uint8_t  type = 0, code = 0;
    uint16_t checksum = 0;
    uint32_t restOfHeader = 0;
    uint16_t identifier = 0;
    uint16_t sequenceNumber = 0;
    bool     isV6 = false;
    bool     checksumValid = false;

    QString name() const override { return isV6 ? QStringLiteral("ICMPv6") : QStringLiteral("ICMP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace IcmpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
    size_t parseV6(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
