#include "TcpParser.h"
#include "utils/ChecksumUtils.h"

QString TcpLayer::formatFlags(bool fin, bool syn, bool rst, bool psh, bool ack, bool urg) {
    QStringList flags;
    if (urg) flags << "URG";
    if (ack) flags << "ACK";
    if (psh) flags << "PSH";
    if (rst) flags << "RST";
    if (syn) flags << "SYN";
    if (fin) flags << "FIN";
    return flags.isEmpty() ? QStringLiteral("None") : flags.join(", ");
}

QString TcpLayer::summary() const {
    QString flagStr = formatFlags(fin, syn, rst, psh, ack, urg);
    return QString("TCP, Src Port: %1, Dst Port: %2, [%3]")
        .arg(srcPort).arg(dstPort).arg(flagStr);
}

QList<ProtocolField> TcpLayer::fields() const {
    size_t off = m_headerOffset;

    QList<ProtocolField> flagSubs = {
        {"URG", urg ? "1" : "0", off + 13, 1, false, {}},
        {"ACK", ack ? "1" : "0", off + 13, 1, false, {}},
        {"PSH", psh ? "1" : "0", off + 13, 1, false, {}},
        {"RST", rst ? "1" : "0", off + 13, 1, false, {}},
        {"SYN", syn ? "1" : "0", off + 13, 1, false, {}},
        {"FIN", fin ? "1" : "0", off + 13, 1, false, {}},
    };

    QList<ProtocolField> result;
    result.append({"Source Port",      QString::number(srcPort),     off,      2, true,  {}});
    result.append({"Destination Port", QString::number(dstPort),     off + 2,  2, true,  {}});
    result.append({"Sequence Number",  QString::number(seqNum),      off + 4,  4, true,  {}});
    result.append({"Ack Number",       QString::number(ackNum),      off + 8,  4, true,  {}});
    result.append({"Data Offset",      QString("%1 bytes (%2)").arg(dataOffset * 4).arg(dataOffset),
                                       off + 12, 1, true, {}});
    result.append({"Flags",            formatFlags(fin, syn, rst, psh, ack, urg), off + 13, 1, true, flagSubs});
    result.append({"Window Size",      QString::number(window),      off + 14, 2, true,  {}});
    result.append({"Checksum",         QString("0x%1").arg(checksum, 4, 16, QChar('0')), off + 16, 2, true,
        {{"Status", checksumValid ? "Valid" : "INVALID", 0, 0, false, {}}}});
    result.append({"Urgent Pointer",   QString::number(urgPtr),      off + 18, 2, true,  {}});

    if (!optionFields.isEmpty()) {
        result.append({"Options", QString("%1 bytes").arg(dataOffset * 4 - 20),
                       off + 20, static_cast<size_t>(dataOffset * 4 - 20), false, optionFields});
    }

    return result;
}

bool TcpLayer::applyEdit(int fieldIndex, const QString &newValue,
                         uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;
    if (field.byteOffset + field.byteLength > packetLen) return false;

    size_t off = m_headerOffset;
    bool ok;

    if (field.name == "Sequence Number" || field.name == "Ack Number") {
        uint32_t val = newValue.toUInt(&ok);
        if (!ok) return false;
        size_t o = field.byteOffset;
        rawPacket[o]     = static_cast<uint8_t>((val >> 24) & 0xFF);
        rawPacket[o + 1] = static_cast<uint8_t>((val >> 16) & 0xFF);
        rawPacket[o + 2] = static_cast<uint8_t>((val >> 8) & 0xFF);
        rawPacket[o + 3] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Data Offset") {
        int val = newValue.toInt(&ok);
        if (!ok || val < 5 || val > 15) return false;
        rawPacket[off + 12] = static_cast<uint8_t>((val << 4) | (rawPacket[off + 12] & 0x0F));
        return true;
    }
    if (field.name == "Flags") {
        uint8_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = static_cast<uint8_t>(newValue.mid(2).toUShort(&ok, 16));
        else
            val = static_cast<uint8_t>(newValue.toUShort(&ok));
        if (!ok) return false;
        rawPacket[off + 13] = val;
        return true;
    }
    if (field.name == "Checksum") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        rawPacket[off + 16] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 17] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    uint16_t val = newValue.toUShort(&ok);
    if (!ok) return false;
    rawPacket[field.byteOffset]     = static_cast<uint8_t>(val >> 8);
    rawPacket[field.byteOffset + 1] = static_cast<uint8_t>(val & 0xFF);
    return true;
}

size_t TcpParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 20 > len) return 0;

    const uint8_t *hdr = data + offset;

    auto layer = std::make_shared<TcpLayer>();
    layer->m_headerOffset = offset;
    layer->srcPort = (static_cast<uint16_t>(hdr[0]) << 8) | hdr[1];
    layer->dstPort = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    layer->seqNum = (static_cast<uint32_t>(hdr[4]) << 24) | (static_cast<uint32_t>(hdr[5]) << 16)
                  | (static_cast<uint32_t>(hdr[6]) << 8) | hdr[7];
    layer->ackNum = (static_cast<uint32_t>(hdr[8]) << 24) | (static_cast<uint32_t>(hdr[9]) << 16)
                  | (static_cast<uint32_t>(hdr[10]) << 8) | hdr[11];
    layer->dataOffset = (hdr[12] >> 4) & 0x0F;

    size_t headerLen = static_cast<size_t>(layer->dataOffset) * 4;
    if (headerLen < 20 || offset + headerLen > len) return 0;
    layer->m_headerLength = headerLen;

    uint8_t flagsByte = hdr[13];
    layer->fin = (flagsByte & 0x01) != 0;
    layer->syn = (flagsByte & 0x02) != 0;
    layer->rst = (flagsByte & 0x04) != 0;
    layer->psh = (flagsByte & 0x08) != 0;
    layer->ack = (flagsByte & 0x10) != 0;
    layer->urg = (flagsByte & 0x20) != 0;

    layer->window = (static_cast<uint16_t>(hdr[14]) << 8) | hdr[15];
    layer->checksum = (static_cast<uint16_t>(hdr[16]) << 8) | hdr[17];
    layer->urgPtr = (static_cast<uint16_t>(hdr[18]) << 8) | hdr[19];

    if (headerLen > 20) {
        size_t optOff = offset + 20;
        size_t optEnd = offset + headerLen;
        QList<ProtocolField> optSubs;

        while (optOff < optEnd) {
            uint8_t kind = data[optOff];
            if (kind == 0) break;
            if (kind == 1) { ++optOff; continue; }
            if (optOff + 1 >= optEnd) break;
            uint8_t optLen = data[optOff + 1];
            if (optLen < 2 || optOff + optLen > optEnd) break;

            switch (kind) {
            case 2:
                if (optLen == 4) {
                    layer->mss = (static_cast<uint16_t>(data[optOff + 2]) << 8) | data[optOff + 3];
                    optSubs.append({"MSS", QString::number(layer->mss), optOff, 4, false, {}});
                }
                break;
            case 3:
                if (optLen == 3) {
                    layer->windowScale = data[optOff + 2];
                    optSubs.append({"Window Scale", QString::number(layer->windowScale), optOff, 3, false, {}});
                }
                break;
            case 4:
                if (optLen == 2) {
                    layer->sackPermitted = true;
                    optSubs.append({"SACK Permitted", "Yes", optOff, 2, false, {}});
                }
                break;
            case 5: {
                int blocks = (optLen - 2) / 8;
                QList<ProtocolField> sackSubs;
                for (int b = 0; b < blocks; ++b) {
                    size_t base = optOff + 2 + static_cast<size_t>(b) * 8;
                    if (base + 8 > optEnd) break;
                    uint32_t left = (static_cast<uint32_t>(data[base]) << 24)
                                  | (static_cast<uint32_t>(data[base + 1]) << 16)
                                  | (static_cast<uint32_t>(data[base + 2]) << 8)
                                  | data[base + 3];
                    uint32_t right = (static_cast<uint32_t>(data[base + 4]) << 24)
                                   | (static_cast<uint32_t>(data[base + 5]) << 16)
                                   | (static_cast<uint32_t>(data[base + 6]) << 8)
                                   | data[base + 7];
                    sackSubs.append({QString("Block %1").arg(b + 1),
                                     QString("%1-%2").arg(left).arg(right), base, 8, false, {}});
                }
                optSubs.append({"SACK", QString("%1 block(s)").arg(blocks), optOff, optLen, false, sackSubs});
                break;
            }
            case 8:
                if (optLen == 10) {
                    layer->tsVal = (static_cast<uint32_t>(data[optOff + 2]) << 24)
                                 | (static_cast<uint32_t>(data[optOff + 3]) << 16)
                                 | (static_cast<uint32_t>(data[optOff + 4]) << 8)
                                 | data[optOff + 5];
                    layer->tsEcr = (static_cast<uint32_t>(data[optOff + 6]) << 24)
                                 | (static_cast<uint32_t>(data[optOff + 7]) << 16)
                                 | (static_cast<uint32_t>(data[optOff + 8]) << 8)
                                 | data[optOff + 9];
                    QList<ProtocolField> tsSubs;
                    tsSubs.append({"TSval", QString::number(layer->tsVal), optOff + 2, 4, false, {}});
                    tsSubs.append({"TSecr", QString::number(layer->tsEcr), optOff + 6, 4, false, {}});
                    optSubs.append({"Timestamps", "", optOff, 10, false, tsSubs});
                }
                break;
            default:
                optSubs.append({QString("Option %1").arg(kind),
                                QString("%1 bytes").arg(optLen), optOff, optLen, false, {}});
                break;
            }
            optOff += optLen;
        }

        layer->optionFields = optSubs;
    }

    layer->checksumValid = ChecksumUtils::validateTcpUdp(data, len, 0, offset, 6);

    packet.protocol = QStringLiteral("TCP");
    packet.protocolFlags |= Packet::kProtoTCP;
    packet.layers.push_back(layer);
    return offset + headerLen;
}
