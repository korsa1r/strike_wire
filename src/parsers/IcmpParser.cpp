#include "IcmpParser.h"
#include "utils/ChecksumUtils.h"

static QString icmpTypeName(uint8_t type) {
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:  return "Destination Unreachable";
        case 8:  return "Echo Request";
        case 11: return "Time Exceeded";
        default: return QString::number(type);
    }
}

static QString icmpCodeDescription(uint8_t type, uint8_t code) {
    if (type == 3) {
        switch (code) {
            case 0:  return "Network Unreachable";
            case 1:  return "Host Unreachable";
            case 2:  return "Protocol Unreachable";
            case 3:  return "Port Unreachable";
            case 4:  return "Fragmentation Needed";
            default: return QString("Code %1").arg(code);
        }
    }
    if (type == 11) {
        switch (code) {
            case 0: return "TTL Expired in Transit";
            case 1: return "Fragment Reassembly Time Exceeded";
            default: return QString("Code %1").arg(code);
        }
    }
    return QString("Code %1").arg(code);
}

QString IcmpLayer::summary() const {
    if (isV6)
        return QString("ICMPv6 (type %1, code %2)").arg(type).arg(code);
    return QString("ICMP %1 (type %2, code %3)")
        .arg(icmpTypeName(type)).arg(type).arg(code);
}

QList<ProtocolField> IcmpLayer::fields() const {
    size_t off = m_headerOffset;

    QList<ProtocolField> codeSubs;
    if (!isV6) {
        codeSubs = {
            {"Description", icmpCodeDescription(type, code), off + 1, 1, false, {}},
        };
    }

    QList<ProtocolField> result;
    result.append({"Type", QString("%1 (%2)").arg(type).arg(isV6 ? QString::number(type) : icmpTypeName(type)),
                   off, 1, true, {}});
    result.append({"Code", QString::number(code), off + 1, 1, true, codeSubs});
    result.append({"Checksum", QString("0x%1").arg(checksum, 4, 16, QChar('0')), off + 2, 2, true,
        {{"Status", checksumValid ? "Valid" : "INVALID", 0, 0, false, {}}}});

    if (!isV6 && (type == 0 || type == 8)) {
        QList<ProtocolField> echoSubs = {
            {"Identifier", QString::number(identifier), off + 4, 2, true, {}},
            {"Sequence Number", QString::number(sequenceNumber), off + 6, 2, true, {}},
        };
        result.append({"Rest of Header", QString("0x%1").arg(restOfHeader, 8, 16, QChar('0')),
                       off + 4, 4, true, echoSubs});
    } else {
        result.append({"Rest of Header", QString("0x%1").arg(restOfHeader, 8, 16, QChar('0')),
                       off + 4, 4, true, {}});
    }

    return result;
}

bool IcmpLayer::applyEdit(int fieldIndex, const QString &newValue,
                          uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;
    if (field.byteOffset + field.byteLength > packetLen) return false;

    bool ok;
    size_t off = m_headerOffset;

    if (field.name == "Checksum") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 2] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 3] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Rest of Header") {
        uint32_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUInt(&ok, 16);
        else
            val = newValue.toUInt(&ok);
        if (!ok) return false;
        rawPacket[off + 4] = static_cast<uint8_t>((val >> 24) & 0xFF);
        rawPacket[off + 5] = static_cast<uint8_t>((val >> 16) & 0xFF);
        rawPacket[off + 6] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[off + 7] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    int val = newValue.toInt(&ok);
    if (!ok || val < 0 || val > 255) return false;
    rawPacket[field.byteOffset] = static_cast<uint8_t>(val);
    return true;
}

size_t IcmpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 8 > len) return 0;

    const uint8_t *hdr = data + offset;
    auto layer = std::make_shared<IcmpLayer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = 8;
    layer->isV6 = false;
    layer->type = hdr[0];
    layer->code = hdr[1];
    layer->checksum = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    layer->restOfHeader = (static_cast<uint32_t>(hdr[4]) << 24) | (static_cast<uint32_t>(hdr[5]) << 16)
                        | (static_cast<uint32_t>(hdr[6]) << 8) | hdr[7];

    if (layer->type == 0 || layer->type == 8) {
        layer->identifier = (static_cast<uint16_t>(hdr[4]) << 8) | hdr[5];
        layer->sequenceNumber = (static_cast<uint16_t>(hdr[6]) << 8) | hdr[7];
    }

    layer->checksumValid = ChecksumUtils::validateIcmp(data, offset, len);

    packet.protocol = QStringLiteral("ICMP");
    packet.protocolFlags |= Packet::kProtoICMP;
    packet.layers.push_back(layer);
    return offset + 8;
}

size_t IcmpParser::parseV6(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 8 > len) return 0;

    const uint8_t *hdr = data + offset;
    auto layer = std::make_shared<IcmpLayer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = 8;
    layer->isV6 = true;
    layer->type = hdr[0];
    layer->code = hdr[1];
    layer->checksum = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    layer->restOfHeader = (static_cast<uint32_t>(hdr[4]) << 24) | (static_cast<uint32_t>(hdr[5]) << 16)
                        | (static_cast<uint32_t>(hdr[6]) << 8) | hdr[7];
    layer->checksumValid = ChecksumUtils::validateIcmpV6(data, 0, offset, len);

    packet.protocol = QStringLiteral("ICMPv6");
    packet.protocolFlags |= Packet::kProtoICMPv6;
    packet.layers.push_back(layer);
    return offset + 8;
}
