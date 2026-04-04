#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class DhcpLayer : public ProtocolLayer {
public:
    uint8_t  op = 0;
    uint8_t  htype = 0;
    uint8_t  hlen = 0;
    uint8_t  hops = 0;
    uint32_t xid = 0;
    uint16_t secs = 0;
    uint16_t flags = 0;
    QString  ciaddr;
    QString  yiaddr;
    QString  siaddr;
    QString  giaddr;
    QString  chaddr;
    uint8_t  messageType = 0;

    struct Option {
        uint8_t code;
        QString value;
    };
    QList<Option> options;

    QString name() const override { return QStringLiteral("DHCP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace DhcpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
