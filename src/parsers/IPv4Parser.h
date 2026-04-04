#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class IPv4Layer : public ProtocolLayer {
public:
    uint8_t  version = 0, ihl = 0, tos = 0, ttl = 0, proto = 0;
    uint16_t totalLength = 0, identification = 0, fragOffset = 0, checksum = 0;
    uint16_t flags = 0;
    uint16_t optionsLength = 0;
    uint32_t srcAddr = 0, dstAddr = 0;

    QString name() const override { return QStringLiteral("IPv4"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;

    static QString ipToString(uint32_t addr);
    static uint32_t stringToIp(const QString &s);
    static QString protocolName(uint8_t proto);
};

namespace IPv4Parser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
