#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class WebSocketLayer : public ProtocolLayer {
public:
    bool     fin = false;
    uint8_t  opcode = 0;
    bool     masked = false;
    uint64_t payloadLength = 0;
    uint32_t maskKey = 0;
    QString  payloadPreview;

    QString name() const override { return QStringLiteral("WebSocket"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace WebSocketParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
