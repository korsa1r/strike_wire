#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class Smb2Layer : public ProtocolLayer {
public:
    bool isSMB1 = false;

    uint32_t netbiosLength = 0;
    uint16_t headerLength = 0;
    uint16_t creditCharge = 0;
    uint32_t status = 0;
    uint16_t command = 0;
    uint16_t creditReqResp = 0;
    uint32_t flags = 0;
    uint32_t nextCommand = 0;
    uint64_t messageId = 0;
    uint32_t processId = 0;
    uint32_t treeId = 0;
    uint64_t sessionId = 0;

    QString name() const override;
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace Smb2Parser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
