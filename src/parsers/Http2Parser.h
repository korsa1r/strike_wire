#pragma once

#include "model/Packet.h"
#include <QPair>
#include <cstdint>
#include <cstddef>

class HpackDecoder;

class Http2Layer : public ProtocolLayer {
public:
    uint8_t  frameType = 0;
    uint8_t  frameFlags = 0;
    uint32_t streamId = 0;
    uint32_t payloadLength = 0;

    QList<QPair<QString, QString>> headers;
    QString pseudoMethod;
    QString pseudoPath;
    QString pseudoStatus;
    QString pseudoAuthority;

    QString name() const override { return QStringLiteral("HTTP/2"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int, const QString &, uint8_t *, size_t) override { return false; }

    static QString frameTypeName(uint8_t type);
    static QStringList decodedFlags(uint8_t type, uint8_t flags);
};

namespace Http2Parser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet,
                 HpackDecoder *decoder = nullptr);
    bool looksLikeHttp2(const uint8_t *data, size_t len);
}
