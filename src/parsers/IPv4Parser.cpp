#include "IPv4Parser.h"
#include <QStringList>
#include <cstring>

QString IPv4Layer::ipToString(uint32_t addr) {
    auto *b = reinterpret_cast<const uint8_t *>(&addr);
    return QString("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
}

uint32_t IPv4Layer::stringToIp(const QString &s) {
    QStringList parts = s.split('.');
    if (parts.size() != 4) return 0;
    uint32_t addr = 0;
    auto *b = reinterpret_cast<uint8_t *>(&addr);
    for (int i = 0; i < 4; ++i)
        b[i] = static_cast<uint8_t>(parts[i].toUInt());
    return addr;
}

QString IPv4Layer::protocolName(uint8_t proto) {
    switch (proto) {
        case 1:  return QStringLiteral("ICMP");
        case 6:  return QStringLiteral("TCP");
        case 17: return QStringLiteral("UDP");
        case 58: return QStringLiteral("ICMPv6");
        default: return QString::number(proto);
    }
}

QString IPv4Layer::summary() const {
    return QString("Internet Protocol Version 4, Src: %1, Dst: %2")
        .arg(ipToString(srcAddr), ipToString(dstAddr));
}

QList<ProtocolField> IPv4Layer::fields() const {
    size_t off = m_headerOffset;

    QList<ProtocolField> flagSubs = {
        {"Reserved", QString::number((flags >> 2) & 1), off + 6, 2, false, {}},
        {"Don't Fragment (DF)", QString::number((flags >> 1) & 1), off + 6, 2, false, {}},
        {"More Fragments (MF)", QString::number(flags & 1), off + 6, 2, false, {}},
    };

    QList<ProtocolField> result;
    result.append({"Version",        QString::number(version),       off,      1, true,  {}});
    result.append({"Header Length",  QString("%1 bytes (%2)").arg(ihl * 4).arg(ihl), off, 1, true, {}});
    result.append({"Type of Service",QString::number(tos),           off + 1,  1, true,  {}});
    result.append({"Total Length",   QString("%1 bytes").arg(totalLength), off + 2, 2, true,  {}});
    result.append({"Identification", QString("0x%1").arg(identification, 4, 16, QChar('0')), off + 4, 2, true, {}});
    result.append({"Flags",          QString("0x%1").arg(flags, 1, 16), off + 6, 2, true, flagSubs});
    result.append({"Fragment Offset",QString::number(fragOffset),     off + 6,  2, true,  {}});
    result.append({"TTL",            QString::number(ttl),            off + 8,  1, true,  {}});
    result.append({"Protocol",       QString("%1 (%2)").arg(protocolName(proto)).arg(proto), off + 9, 1, true, {}});
    result.append({"Checksum",       QString("0x%1").arg(checksum, 4, 16, QChar('0')), off + 10, 2, true, {}});
    result.append({"Source IP",      ipToString(srcAddr),             off + 12, 4, true,  {}});
    result.append({"Destination IP", ipToString(dstAddr),             off + 16, 4, true,  {}});

    if (optionsLength > 0) {
        result.append({"Options", QString("%1 bytes").arg(optionsLength),
                       off + 20, optionsLength, false, {}});
    }

    return result;
}

bool IPv4Layer::applyEdit(int fieldIndex, const QString &newValue,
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
    if (field.name == "Header Length") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 5 || val > 15) return false;
        rawPacket[off] = static_cast<uint8_t>((rawPacket[off] & 0xF0) | (val & 0x0F));
        return true;
    }
    if (field.name == "Type of Service") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        rawPacket[off + 1] = static_cast<uint8_t>(val);
        return true;
    }
    if (field.name == "Total Length") {
        QString cleaned = newValue;
        cleaned.remove(" bytes", Qt::CaseInsensitive);
        uint16_t val = cleaned.trimmed().toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 2] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 3] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Identification") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 4] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 5] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Flags") {
        uint8_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = static_cast<uint8_t>(newValue.mid(2).toUShort(&ok, 16));
        else
            val = static_cast<uint8_t>(newValue.toUShort(&ok));
        if (!ok || val > 7) return false;
        uint16_t flagsFrag = (static_cast<uint16_t>(rawPacket[off + 6]) << 8) | rawPacket[off + 7];
        flagsFrag = (flagsFrag & 0x1FFF) | (static_cast<uint16_t>(val) << 13);
        rawPacket[off + 6] = static_cast<uint8_t>(flagsFrag >> 8);
        rawPacket[off + 7] = static_cast<uint8_t>(flagsFrag & 0xFF);
        return true;
    }
    if (field.name == "Fragment Offset") {
        uint16_t val = newValue.toUShort(&ok);
        if (!ok || val > 0x1FFF) return false;
        uint16_t flagsFrag = (static_cast<uint16_t>(rawPacket[off + 6]) << 8) | rawPacket[off + 7];
        flagsFrag = (flagsFrag & 0xE000) | (val & 0x1FFF);
        rawPacket[off + 6] = static_cast<uint8_t>(flagsFrag >> 8);
        rawPacket[off + 7] = static_cast<uint8_t>(flagsFrag & 0xFF);
        return true;
    }
    if (field.name == "TTL") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        rawPacket[off + 8] = static_cast<uint8_t>(val);
        return true;
    }
    if (field.name == "Protocol") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 0 || val > 255) return false;
        rawPacket[off + 9] = static_cast<uint8_t>(val);
        return true;
    }
    if (field.name == "Checksum") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 10] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 11] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Source IP" || field.name == "Destination IP") {
        uint32_t addr = stringToIp(newValue);
        std::memcpy(rawPacket + field.byteOffset, &addr, 4);
        return true;
    }
    return false;
}

size_t IPv4Parser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 20 > len) return 0;

    const uint8_t *hdr = data + offset;
    uint8_t ver = (hdr[0] >> 4) & 0x0F;
    if (ver != 4) return 0;

    uint8_t ihl = hdr[0] & 0x0F;
    size_t headerLen = static_cast<size_t>(ihl) * 4;
    if (headerLen < 20 || offset + headerLen > len) return 0;

    auto layer = std::make_shared<IPv4Layer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = headerLen;
    layer->version = ver;
    layer->ihl = ihl;
    layer->tos = hdr[1];
    layer->totalLength = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    layer->identification = (static_cast<uint16_t>(hdr[4]) << 8) | hdr[5];
    uint16_t flagsFrag = (static_cast<uint16_t>(hdr[6]) << 8) | hdr[7];
    layer->flags = (flagsFrag >> 13) & 0x07;
    layer->fragOffset = flagsFrag & 0x1FFF;
    layer->ttl = hdr[8];
    layer->proto = hdr[9];
    layer->checksum = (static_cast<uint16_t>(hdr[10]) << 8) | hdr[11];
    std::memcpy(&layer->srcAddr, hdr + 12, 4);
    std::memcpy(&layer->dstAddr, hdr + 16, 4);

    if (ihl > 5)
        layer->optionsLength = static_cast<uint16_t>((ihl - 5) * 4);

    packet.srcIp = IPv4Layer::ipToString(layer->srcAddr);
    packet.dstIp = IPv4Layer::ipToString(layer->dstAddr);
    packet.protocolFlags |= Packet::kProtoIPv4;

    packet.layers.push_back(layer);
    return offset + headerLen;
}
