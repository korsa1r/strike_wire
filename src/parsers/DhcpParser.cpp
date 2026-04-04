#include "DhcpParser.h"
#include "log/Logger.h"
#include <cstring>

static QString dhcpMessageTypeName(uint8_t type) {
    switch (type) {
        case 1: return "Discover";
        case 2: return "Offer";
        case 3: return "Request";
        case 4: return "Decline";
        case 5: return "Ack";
        case 6: return "Nak";
        case 7: return "Release";
        case 8: return "Inform";
        default: return QString("Unknown (%1)").arg(type);
    }
}

static QString ipv4FromBytes(const uint8_t *b) {
    return QString("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
}

static QString macFromBytes(const uint8_t *b, int len) {
    QStringList parts;
    for (int i = 0; i < len && i < 6; ++i)
        parts << QString("%1").arg(b[i], 2, 16, QChar('0'));
    return parts.join(':');
}

static bool parseIpv4ToBytes(const QString &ip, uint8_t out[4]) {
    QStringList parts = ip.split('.');
    if (parts.size() != 4) return false;
    for (int i = 0; i < 4; ++i) {
        bool ok;
        int v = parts[i].toInt(&ok);
        if (!ok || v < 0 || v > 255) return false;
        out[i] = static_cast<uint8_t>(v);
    }
    return true;
}

static QString dhcpOptionName(uint8_t code) {
    switch (code) {
        case 1:  return "Subnet Mask";
        case 3:  return "Router";
        case 6:  return "DNS Servers";
        case 12: return "Hostname";
        case 15: return "Domain Name";
        case 28: return "Broadcast Address";
        case 33: return "Static Route";
        case 42: return "NTP Servers";
        case 51: return "Lease Time";
        case 53: return "Message Type";
        case 54: return "Server Identifier";
        case 55: return "Parameter Request List";
        case 58: return "Renewal Time";
        case 59: return "Rebinding Time";
        case 61: return "Client Identifier";
        default: return QString("Option %1").arg(code);
    }
}

static QString formatOptionValue(uint8_t code, const uint8_t *val, uint8_t len) {
    if (len == 0) return QString();

    if ((code == 1 || code == 3 || code == 6 || code == 28 || code == 42 || code == 54) && (len % 4 == 0)) {
        QStringList ips;
        for (uint8_t i = 0; i < len; i += 4)
            ips << ipv4FromBytes(val + i);
        return ips.join(", ");
    }
    if ((code == 51 || code == 58 || code == 59) && len == 4) {
        uint32_t secs = (static_cast<uint32_t>(val[0]) << 24) | (static_cast<uint32_t>(val[1]) << 16)
                      | (static_cast<uint32_t>(val[2]) << 8) | val[3];
        return QString("%1 seconds").arg(secs);
    }
    if (code == 53 && len == 1) {
        return dhcpMessageTypeName(val[0]);
    }
    if (code == 12 || code == 15) {
        return QString::fromLatin1(reinterpret_cast<const char *>(val), len);
    }
    QStringList hex;
    for (uint8_t i = 0; i < len; ++i)
        hex << QString("%1").arg(val[i], 2, 16, QChar('0'));
    return hex.join(' ');
}

QString DhcpLayer::summary() const {
    if (messageType != 0)
        return QString("DHCP %1").arg(dhcpMessageTypeName(messageType));
    return QString("DHCP %1").arg(op == 1 ? "Request" : "Reply");
}

QList<ProtocolField> DhcpLayer::fields() const {
    size_t off = m_headerOffset;
    QList<ProtocolField> result;

    result.append({"Op", op == 1 ? "Boot Request (1)" : "Boot Reply (2)",
                   off, 1, true, {}});
    result.append({"Hardware Type", QString::number(htype), off + 1, 1, false, {}});
    result.append({"Hardware Addr Length", QString::number(hlen), off + 2, 1, false, {}});
    result.append({"Hops", QString::number(hops), off + 3, 1, false, {}});
    result.append({"Transaction ID", QString("0x%1").arg(xid, 8, 16, QChar('0')),
                   off + 4, 4, true, {}});
    result.append({"Seconds", QString::number(secs), off + 8, 2, true, {}});
    result.append({"Flags", QString("0x%1").arg(flags, 4, 16, QChar('0')),
                   off + 10, 2, true, {}});
    result.append({"Client IP", ciaddr, off + 12, 4, true, {}});
    result.append({"Your IP", yiaddr, off + 16, 4, true, {}});
    result.append({"Server IP", siaddr, off + 20, 4, true, {}});
    result.append({"Gateway IP", giaddr, off + 24, 4, true, {}});
    result.append({"Client MAC", chaddr, off + 28, 6, false, {}});

    if (messageType != 0)
        result.append({"Message Type", dhcpMessageTypeName(messageType), off, 0, false, {}});

    for (const auto &opt : options) {
        result.append({dhcpOptionName(opt.code), opt.value, off, 0, false, {}});
    }

    return result;
}

bool DhcpLayer::applyEdit(int fieldIndex, const QString &newValue,
                           uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;

    bool ok;
    size_t off = m_headerOffset;

    if (field.name == "Op") {
        uint8_t val = newValue.toUShort(&ok);
        if (!ok || (val != 1 && val != 2)) return false;
        if (off + 1 > packetLen) return false;
        rawPacket[off] = val;
        op = val;
        return true;
    }
    if (field.name == "Transaction ID") {
        uint32_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUInt(&ok, 16);
        else
            val = newValue.toUInt(&ok);
        if (!ok) return false;
        if (off + 8 > packetLen) return false;
        rawPacket[off + 4] = static_cast<uint8_t>((val >> 24) & 0xFF);
        rawPacket[off + 5] = static_cast<uint8_t>((val >> 16) & 0xFF);
        rawPacket[off + 6] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[off + 7] = static_cast<uint8_t>(val & 0xFF);
        xid = val;
        return true;
    }
    if (field.name == "Seconds") {
        uint16_t val = newValue.toUShort(&ok);
        if (!ok) return false;
        if (off + 10 > packetLen) return false;
        rawPacket[off + 8] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[off + 9] = static_cast<uint8_t>(val & 0xFF);
        secs = val;
        return true;
    }
    if (field.name == "Flags") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        if (off + 12 > packetLen) return false;
        rawPacket[off + 10] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[off + 11] = static_cast<uint8_t>(val & 0xFF);
        flags = val;
        return true;
    }

    uint8_t ipBytes[4];
    if (!parseIpv4ToBytes(newValue, ipBytes)) return false;

    if (field.name == "Client IP") {
        if (off + 16 > packetLen) return false;
        std::memcpy(rawPacket + off + 12, ipBytes, 4);
        ciaddr = newValue;
        return true;
    }
    if (field.name == "Your IP") {
        if (off + 20 > packetLen) return false;
        std::memcpy(rawPacket + off + 16, ipBytes, 4);
        yiaddr = newValue;
        return true;
    }
    if (field.name == "Server IP") {
        if (off + 24 > packetLen) return false;
        std::memcpy(rawPacket + off + 20, ipBytes, 4);
        siaddr = newValue;
        return true;
    }
    if (field.name == "Gateway IP") {
        if (off + 28 > packetLen) return false;
        std::memcpy(rawPacket + off + 24, ipBytes, 4);
        giaddr = newValue;
        return true;
    }

    return false;
}

size_t DhcpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 240 > len) return 0;

    const uint8_t *hdr = data + offset;

    if (hdr[236] != 0x63 || hdr[237] != 0x82 || hdr[238] != 0x53 || hdr[239] != 0x63)
        return 0;

    if (hdr[0] != 1 && hdr[0] != 2) return 0;

    auto layer = std::make_shared<DhcpLayer>();
    layer->m_headerOffset = offset;

    layer->op    = hdr[0];
    layer->htype = hdr[1];
    layer->hlen  = hdr[2];
    layer->hops  = hdr[3];
    layer->xid   = (static_cast<uint32_t>(hdr[4]) << 24) | (static_cast<uint32_t>(hdr[5]) << 16)
                 | (static_cast<uint32_t>(hdr[6]) << 8)  | hdr[7];
    layer->secs  = (static_cast<uint16_t>(hdr[8]) << 8) | hdr[9];
    layer->flags = (static_cast<uint16_t>(hdr[10]) << 8) | hdr[11];

    layer->ciaddr = ipv4FromBytes(hdr + 12);
    layer->yiaddr = ipv4FromBytes(hdr + 16);
    layer->siaddr = ipv4FromBytes(hdr + 20);
    layer->giaddr = ipv4FromBytes(hdr + 24);
    layer->chaddr = macFromBytes(hdr + 28, layer->hlen);

    size_t avail = len - offset;
    size_t pos = 240;
    while (pos < avail) {
        uint8_t optCode = hdr[pos];
        if (optCode == 255) {
            ++pos;
            break;
        }
        if (optCode == 0) {
            ++pos;
            continue;
        }
        if (pos + 1 >= avail) break;
        uint8_t optLen = hdr[pos + 1];
        if (pos + 2 > avail || optLen > avail - pos - 2) break;

        const uint8_t *optVal = hdr + pos + 2;

        if (optCode == 53 && optLen == 1) {
            if (optVal[0] >= 1 && optVal[0] <= 8)
                layer->messageType = optVal[0];
            else
                Logger::instance().warn(QString("DHCP: invalid message type %1").arg(optVal[0]));
        }

        layer->options.append({optCode, formatOptionValue(optCode, optVal, optLen)});
        pos += 2 + optLen;
    }

    layer->m_headerLength = pos;
    packet.protocol = QStringLiteral("DHCP");
    packet.protocolFlags |= Packet::kProtoDHCP;
    packet.layers.push_back(layer);
    return 0;
}
