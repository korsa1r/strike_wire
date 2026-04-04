#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class SmtpLayer : public ProtocolLayer {
public:
    bool     isResponse = false;
    QString  command;
    QString  argument;
    uint16_t responseCode = 0;
    QString  responseText;

    QString name() const override { return QStringLiteral("SMTP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace SmtpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
