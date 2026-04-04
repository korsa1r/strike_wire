#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>

class DnsLayer : public ProtocolLayer {
public:
    uint16_t transactionId = 0, flags = 0;
    uint16_t questionCount = 0, answerCount = 0, authorityCount = 0, additionalCount = 0;

    struct Question {
        QString name;
        uint16_t type = 0, cls = 0;
    };

    struct Record {
        QString name;
        uint16_t type = 0, cls = 0;
        uint32_t ttl = 0;
        QString rdata;
    };

    QList<Question> questions;
    QList<Record>   answers;
    QList<Record>   authorities;
    QList<Record>   additionals;

    QString name() const override { return QStringLiteral("DNS"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace DnsParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
