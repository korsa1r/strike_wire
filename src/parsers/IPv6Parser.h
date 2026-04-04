#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class IPv6Layer : public ProtocolLayer {
public:
    uint8_t  version = 0, trafficClass = 0, nextHeader = 0, hopLimit = 0;
    uint8_t  finalNextHeader = 0;
    uint16_t extensionHeadersLength = 0;
    uint32_t flowLabel = 0;
    uint16_t payloadLength = 0;
    uint8_t  srcAddr[16]{};
    uint8_t  dstAddr[16]{};

    QString name() const override { return QStringLiteral("IPv6"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;

    static QString ipv6ToString(const uint8_t addr[16]);
    static QString nextHeaderName(uint8_t nh);
    static size_t walkExtensionHeaders(const uint8_t *data, size_t len,
                                       size_t startOffset, uint8_t initialNh,
                                       uint8_t &finalNh);
};

namespace IPv6Parser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
