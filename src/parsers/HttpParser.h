#pragma once

#include "model/Packet.h"
#include <QPair>
#include <cstdint>
#include <cstddef>

class HttpLayer : public ProtocolLayer {
public:
    QString requestLine;
    QString httpVersion;
    QList<QPair<QString, QString>> headers;
    bool isRequest = true;
    bool isChunked = false;
    qulonglong contentLength = 0;

    QString name() const override { return QStringLiteral("HTTP"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace HttpParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
