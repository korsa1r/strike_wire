#include "WebSocketParser.h"
#include <cstring>
#include <algorithm>

static QString opcodeName(uint8_t opcode) {
    switch (opcode) {
        case 0:  return "Continuation";
        case 1:  return "Text";
        case 2:  return "Binary";
        case 8:  return "Close";
        case 9:  return "Ping";
        case 10: return "Pong";
        default: return QString("Unknown (0x%1)").arg(opcode, 1, 16);
    }
}

QString WebSocketLayer::summary() const {
    QString opName = opcodeName(opcode);
    QString s;
    if (opcode == 1 || opcode == 2)
        s = QString("WebSocket %1 (%2 bytes)").arg(opName).arg(payloadLength);
    else
        s = QString("WebSocket %1").arg(opName);
    if (!fin)
        s += " [fragment]";
    return s;
}

QList<ProtocolField> WebSocketLayer::fields() const {
    size_t off = m_headerOffset;
    QList<ProtocolField> result;

    result.append({"FIN", fin ? "1" : "0", off, 1, true, {}});
    result.append({"Opcode", QString("%1 (%2)").arg(opcode).arg(opcodeName(opcode)),
                   off, 1, true, {}});
    result.append({"Masked", masked ? "Yes" : "No", off + 1, 1, false, {}});
    result.append({"Payload Length", QString::number(payloadLength), off + 1, 0, false, {}});

    if (masked)
        result.append({"Mask Key", QString("0x%1").arg(maskKey, 8, 16, QChar('0')),
                       off, 4, true, {}});

    if (!payloadPreview.isEmpty())
        result.append({"Payload Preview", payloadPreview, off, 0, false, {}});

    return result;
}

bool WebSocketLayer::applyEdit(int fieldIndex, const QString &newValue,
                                uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    if (!f[fieldIndex].editable) return false;

    size_t off = m_headerOffset;
    if (off >= packetLen) return false;

    if (f[fieldIndex].name == "FIN") {
        bool val = (newValue == "1" || newValue.toLower() == "true");
        if (val)
            rawPacket[off] |= 0x80;
        else
            rawPacket[off] &= ~0x80;
        fin = val;
        return true;
    }
    if (f[fieldIndex].name == "Opcode") {
        bool ok;
        uint8_t val = static_cast<uint8_t>(newValue.toUShort(&ok));
        if (!ok || val > 0x0F) return false;
        rawPacket[off] = (rawPacket[off] & 0xF0) | (val & 0x0F);
        opcode = val;
        return true;
    }
    if (f[fieldIndex].name == "Mask Key") {
        bool ok;
        uint32_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUInt(&ok, 16);
        else
            val = newValue.toUInt(&ok, 16);
        if (!ok) return false;

        size_t maskOff = off + 2;
        uint8_t lenByte = rawPacket[off + 1] & 0x7F;
        if (lenByte == 126) maskOff += 2;
        else if (lenByte == 127) maskOff += 8;

        if (maskOff + 4 > packetLen) return false;
        rawPacket[maskOff]     = static_cast<uint8_t>((val >> 24) & 0xFF);
        rawPacket[maskOff + 1] = static_cast<uint8_t>((val >> 16) & 0xFF);
        rawPacket[maskOff + 2] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[maskOff + 3] = static_cast<uint8_t>(val & 0xFF);
        maskKey = val;
        return true;
    }
    return false;
}

size_t WebSocketParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 2 > len) return 0;

    const uint8_t *frame = data + offset;

    if (frame[0] & 0x70) return 0;

    uint8_t opcode = frame[0] & 0x0F;
    if (opcode > 2 && opcode < 8) return 0;
    if (opcode > 10) return 0;

    bool isFin = (frame[0] & 0x80) != 0;
    bool isMasked = (frame[1] & 0x80) != 0;
    uint8_t lenByte = frame[1] & 0x7F;

    uint64_t payloadLen = 0;
    size_t headerSize = 2;

    if (lenByte < 126) {
        payloadLen = lenByte;
    } else if (lenByte == 126) {
        if (offset + 4 > len) return 0;
        payloadLen = (static_cast<uint16_t>(frame[2]) << 8) | frame[3];
        headerSize = 4;
    } else {
        if (offset + 10 > len) return 0;
        payloadLen = 0;
        for (int i = 0; i < 8; ++i)
            payloadLen = (payloadLen << 8) | frame[2 + i];
        headerSize = 10;
    }

    uint32_t maskKey = 0;
    if (isMasked) {
        if (offset + headerSize + 4 > len) return 0;
        maskKey = (static_cast<uint32_t>(frame[headerSize]) << 24)
                | (static_cast<uint32_t>(frame[headerSize + 1]) << 16)
                | (static_cast<uint32_t>(frame[headerSize + 2]) << 8)
                | frame[headerSize + 3];
        headerSize += 4;
    }

    if (payloadLen > SIZE_MAX - headerSize) return 0;
    size_t totalFrame = headerSize + static_cast<size_t>(payloadLen);
    size_t available = len - offset;
    if (headerSize > available) return 0;

    if (opcode == 0 && payloadLen == 0 && !isFin) return 0;

    auto layer = std::make_shared<WebSocketLayer>();
    layer->m_headerOffset = offset;
    layer->fin = isFin;
    layer->opcode = opcode;
    layer->masked = isMasked;
    layer->payloadLength = payloadLen;
    layer->maskKey = maskKey;

    size_t payloadOff = offset + headerSize;
    size_t previewLen = (std::min)(static_cast<size_t>(payloadLen),
                                   (std::min)(static_cast<size_t>(128), available - headerSize));
    if (previewLen > 0 && payloadOff + previewLen <= len) {
        QByteArray preview(reinterpret_cast<const char *>(data + payloadOff),
                           static_cast<int>(previewLen));
        if (isMasked) {
            uint8_t mask[4] = {
                static_cast<uint8_t>((maskKey >> 24) & 0xFF),
                static_cast<uint8_t>((maskKey >> 16) & 0xFF),
                static_cast<uint8_t>((maskKey >> 8) & 0xFF),
                static_cast<uint8_t>(maskKey & 0xFF)
            };
            for (int i = 0; i < preview.size(); ++i)
                preview[i] = preview[i] ^ mask[i % 4];
        }

        if (opcode == 1) {
            layer->payloadPreview = QString::fromUtf8(preview);
        } else {
            layer->payloadPreview = preview.toHex(' ');
        }
    }

    layer->m_headerLength = (std::min)(totalFrame, available);
    packet.protocol = QStringLiteral("WebSocket");
    packet.protocolFlags |= Packet::kProtoWebSocket;
    packet.layers.push_back(layer);
    return 0;
}
