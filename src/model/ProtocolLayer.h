#pragma once

#include <QString>
#include <QByteArray>
#include <QList>
#include <cstdint>
#include <cstddef>

struct ProtocolField {
    QString name;
    QString displayValue;
    size_t  byteOffset;
    size_t  byteLength;
    bool    editable;
    QList<ProtocolField> subFields;
};

class ProtocolLayer {
public:
    virtual ~ProtocolLayer() = default;

    virtual QString name() const = 0;
    virtual QString summary() const { return name(); }
    virtual QList<ProtocolField> fields() const = 0;

    virtual bool applyEdit(int fieldIndex, const QString &newValue,
                           uint8_t *rawPacket, size_t packetLen) = 0;

    size_t headerOffset() const { return m_headerOffset; }
    size_t headerLength() const { return m_headerLength; }

    size_t m_headerOffset = 0;
    size_t m_headerLength = 0;
};
