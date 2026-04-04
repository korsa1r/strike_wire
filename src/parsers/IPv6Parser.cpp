#include "IPv6Parser.h"
#include <cstring>

QString IPv6Layer::ipv6ToString(const uint8_t addr[16]) {
    uint16_t groups[8];
    for (int i = 0; i < 8; ++i)
        groups[i] = (static_cast<uint16_t>(addr[i * 2]) << 8) | addr[i * 2 + 1];

    int bestStart = -1, bestLen = 0;
    int curStart = -1, curLen = 0;
    for (int i = 0; i < 8; ++i) {
        if (groups[i] == 0) {
            if (curStart < 0) curStart = i;
            ++curLen;
        } else {
            if (curLen > bestLen && curLen >= 2) {
                bestStart = curStart;
                bestLen = curLen;
            }
            curStart = -1;
            curLen = 0;
        }
    }
    if (curLen > bestLen && curLen >= 2) {
        bestStart = curStart;
        bestLen = curLen;
    }

    QString result;
    for (int i = 0; i < 8; ++i) {
        if (bestStart >= 0 && i == bestStart) {
            result += (i == 0) ? QStringLiteral("::") : QStringLiteral(":");
            i += bestLen - 1;
            continue;
        }
        if (i > 0 && !(bestStart >= 0 && i == bestStart + bestLen))
            result += ':';
        result += QString::number(groups[i], 16);
    }

    return result;
}

QString IPv6Layer::nextHeaderName(uint8_t nh) {
    switch (nh) {
        case 6:  return QStringLiteral("TCP");
        case 17: return QStringLiteral("UDP");
        case 58: return QStringLiteral("ICMPv6");
        case 0:  return QStringLiteral("Hop-by-Hop Options");
        case 43: return QStringLiteral("Routing");
        case 44: return QStringLiteral("Fragment");
        case 51: return QStringLiteral("Authentication Header");
        case 60: return QStringLiteral("Destination Options");
        default: return QString::number(nh);
    }
}

static bool isExtensionHeader(uint8_t nh) {
    return nh == 0 || nh == 43 || nh == 44 || nh == 51 || nh == 60;
}

size_t IPv6Layer::walkExtensionHeaders(const uint8_t *data, size_t len,
                                       size_t startOffset, uint8_t initialNh,
                                       uint8_t &finalNh) {
    size_t off = startOffset;
    uint8_t nh = initialNh;

    while (isExtensionHeader(nh)) {
        if (off + 2 > len) break;

        uint8_t nextNh = data[off];
        size_t extLen;

        if (nh == 44)
            extLen = 8;
        else if (nh == 51)
            extLen = static_cast<size_t>(data[off + 1] + 2) * 4;
        else
            extLen = static_cast<size_t>(data[off + 1] + 1) * 8;

        if (off + extLen > len) break;

        off += extLen;
        nh = nextNh;
    }

    finalNh = nh;
    return off;
}

QString IPv6Layer::summary() const {
    return QString("Internet Protocol Version 6, Src: %1, Dst: %2")
        .arg(ipv6ToString(srcAddr), ipv6ToString(dstAddr));
}

QList<ProtocolField> IPv6Layer::fields() const {
    size_t off = m_headerOffset;
    QList<ProtocolField> f;
    f.append({"Version",        QString::number(version),       off,      1, true,  {}});
    f.append({"Traffic Class",  QString::number(trafficClass),  off,      2, true,  {}});
    f.append({"Flow Label",     QString("0x%1").arg(flowLabel, 5, 16, QChar('0')), off, 4, true, {}});
    f.append({"Payload Length", QString::number(payloadLength), off + 4,  2, true,  {}});
    f.append({"Next Header",   QString("%1 (%2)").arg(nextHeaderName(nextHeader)).arg(nextHeader),
                       off + 6, 1, true, {}});
    f.append({"Hop Limit",     QString::number(hopLimit),       off + 7,  1, true,  {}});
    f.append({"Source IP",      ipv6ToString(srcAddr),           off + 8,  16, true, {}});
    f.append({"Destination IP", ipv6ToString(dstAddr),           off + 24, 16, true, {}});
    if (extensionHeadersLength > 0) {
        f.append({"Extension Headers", QString("%1 bytes").arg(extensionHeadersLength),
                           off + 40, extensionHeadersLength, false, {}});
        f.append({"Transport Protocol", QString("%1 (%2)").arg(nextHeaderName(finalNextHeader)).arg(finalNextHeader),
                           0, 0, false, {}});
    }
    return f;
}

bool IPv6Layer::applyEdit(int fieldIndex, const QString &newValue,
                          uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;
    if (field.byteOffset + field.byteLength > packetLen) return false;

    size_t off = m_headerOffset;
    bool ok;

    if (field.name == "Version") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 15) return false;
        rawPacket[off] = static_cast<uint8_t>((val << 4) | (rawPacket[off] & 0x0F));
        return true;
    }
    if (field.name == "Traffic Class") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        uint32_t first4 = (static_cast<uint32_t>(rawPacket[off]) << 24)
                        | (static_cast<uint32_t>(rawPacket[off + 1]) << 16)
                        | (static_cast<uint32_t>(rawPacket[off + 2]) << 8)
                        | rawPacket[off + 3];
        first4 = (first4 & 0xF00FFFFF) | (static_cast<uint32_t>(val) << 20);
        rawPacket[off]     = static_cast<uint8_t>((first4 >> 24) & 0xFF);
        rawPacket[off + 1] = static_cast<uint8_t>((first4 >> 16) & 0xFF);
        rawPacket[off + 2] = static_cast<uint8_t>((first4 >> 8) & 0xFF);
        rawPacket[off + 3] = static_cast<uint8_t>(first4 & 0xFF);
        return true;
    }
    if (field.name == "Flow Label") {
        uint32_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUInt(&ok, 16);
        else
            val = newValue.toUInt(&ok);
        if (!ok || val > 0xFFFFF) return false;
        uint32_t first4 = (static_cast<uint32_t>(rawPacket[off]) << 24)
                        | (static_cast<uint32_t>(rawPacket[off + 1]) << 16)
                        | (static_cast<uint32_t>(rawPacket[off + 2]) << 8)
                        | rawPacket[off + 3];
        first4 = (first4 & 0xFFF00000) | (val & 0xFFFFF);
        rawPacket[off]     = static_cast<uint8_t>((first4 >> 24) & 0xFF);
        rawPacket[off + 1] = static_cast<uint8_t>((first4 >> 16) & 0xFF);
        rawPacket[off + 2] = static_cast<uint8_t>((first4 >> 8) & 0xFF);
        rawPacket[off + 3] = static_cast<uint8_t>(first4 & 0xFF);
        return true;
    }
    if (field.name == "Payload Length") {
        uint16_t val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 4] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 5] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Next Header") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        rawPacket[off + 6] = static_cast<uint8_t>(val);
        return true;
    }
    if (field.name == "Hop Limit") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        rawPacket[off + 7] = static_cast<uint8_t>(val);
        return true;
    }
    if (field.name == "Source IP" || field.name == "Destination IP") {
        QStringList groups = newValue.split(':');
        if (groups.size() != 8) return false;
        uint8_t addr[16];
        for (int i = 0; i < 8; ++i) {
            uint16_t val = groups[i].toUShort(&ok, 16);
            if (!ok) return false;
            addr[i * 2] = static_cast<uint8_t>(val >> 8);
            addr[i * 2 + 1] = static_cast<uint8_t>(val & 0xFF);
        }
        std::memcpy(rawPacket + field.byteOffset, addr, 16);
        return true;
    }
    return false;
}

size_t IPv6Parser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 40 > len) return 0;

    const uint8_t *hdr = data + offset;
    uint8_t ver = (hdr[0] >> 4) & 0x0F;
    if (ver != 6) return 0;

    auto layer = std::make_shared<IPv6Layer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = 40;
    layer->version = ver;
    layer->trafficClass = static_cast<uint8_t>(((hdr[0] & 0x0F) << 4) | ((hdr[1] >> 4) & 0x0F));
    layer->flowLabel = (static_cast<uint32_t>(hdr[1] & 0x0F) << 16)
                     | (static_cast<uint32_t>(hdr[2]) << 8)
                     | hdr[3];
    layer->payloadLength = (static_cast<uint16_t>(hdr[4]) << 8) | hdr[5];
    layer->nextHeader = hdr[6];
    layer->hopLimit = hdr[7];
    std::memcpy(layer->srcAddr, hdr + 8, 16);
    std::memcpy(layer->dstAddr, hdr + 24, 16);

    uint8_t finalNh = layer->nextHeader;
    size_t extEnd = IPv6Layer::walkExtensionHeaders(data, len, offset + 40, layer->nextHeader, finalNh);
    layer->finalNextHeader = finalNh;
    layer->extensionHeadersLength = static_cast<uint16_t>(extEnd - (offset + 40));
    layer->m_headerLength = extEnd - offset;

    packet.srcIp = IPv6Layer::ipv6ToString(layer->srcAddr);
    packet.dstIp = IPv6Layer::ipv6ToString(layer->dstAddr);
    packet.protocolFlags |= Packet::kProtoIPv6;

    packet.layers.push_back(layer);
    return extEnd;
}
