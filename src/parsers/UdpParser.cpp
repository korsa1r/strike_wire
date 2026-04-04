#include "UdpParser.h"
#include "utils/ChecksumUtils.h"

QString UdpLayer::summary() const {
    return QString("UDP, Src Port: %1, Dst Port: %2, Len: %3")
        .arg(srcPort).arg(dstPort).arg(length);
}

QList<ProtocolField> UdpLayer::fields() const {
    size_t off = m_headerOffset;
    return {
        {"Source Port",      QString::number(srcPort),  off,     2, true,  {}},
        {"Destination Port", QString::number(dstPort),  off + 2, 2, true,  {}},
        {"Length",           QString("%1 bytes").arg(length), off + 4, 2, true,  {}},
        {"Checksum",         QString("0x%1").arg(checksum, 4, 16, QChar('0')), off + 6, 2, true,
            {{"Status", checksumValid ? "Valid" : "INVALID", 0, 0, false, {}}}},
    };
}

bool UdpLayer::applyEdit(int fieldIndex, const QString &newValue,
                         uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;
    if (field.byteOffset + field.byteLength > packetLen) return false;

    bool ok;

    if (field.name == "Length") {
        QString cleaned = newValue;
        cleaned.remove(" bytes", Qt::CaseInsensitive);
        uint16_t val = cleaned.trimmed().toUShort(&ok);
        if (!ok) return false;
        rawPacket[field.byteOffset]     = static_cast<uint8_t>(val >> 8);
        rawPacket[field.byteOffset + 1] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Checksum") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[field.byteOffset]     = static_cast<uint8_t>(val >> 8);
        rawPacket[field.byteOffset + 1] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    uint16_t val = newValue.toUShort(&ok);
    if (!ok) return false;
    rawPacket[field.byteOffset]     = static_cast<uint8_t>(val >> 8);
    rawPacket[field.byteOffset + 1] = static_cast<uint8_t>(val & 0xFF);
    return true;
}

size_t UdpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 8 > len) return 0;

    const uint8_t *hdr = data + offset;

    auto layer = std::make_shared<UdpLayer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = 8;
    layer->srcPort  = (static_cast<uint16_t>(hdr[0]) << 8) | hdr[1];
    layer->dstPort  = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    layer->length   = (static_cast<uint16_t>(hdr[4]) << 8) | hdr[5];
    layer->checksum = (static_cast<uint16_t>(hdr[6]) << 8) | hdr[7];
    if (layer->checksum == 0)
        layer->checksumValid = !(packet.protocolFlags & Packet::kProtoIPv6);
    else
        layer->checksumValid = ChecksumUtils::validateTcpUdp(data, len, 0, offset, 17);

    packet.protocol = QStringLiteral("UDP");
    packet.protocolFlags |= Packet::kProtoUDP;
    packet.layers.push_back(layer);
    return offset + 8;
}
