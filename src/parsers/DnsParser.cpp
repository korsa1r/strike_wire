#include "DnsParser.h"
#include <cstring>
#include <QSet>

static QString dnsTypeName(uint16_t type) {
    switch (type) {
        case 1:  return "A";
        case 2:  return "NS";
        case 5:  return "CNAME";
        case 6:  return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        default: return QString::number(type);
    }
}

static int parseDnsName(const uint8_t *data, size_t len, size_t dnsStart,
                        size_t pos, QString &out, int depth = 0) {
    if (depth > 64) return -1;

    int consumed = 0;
    bool jumped = false;
    size_t cur = pos;

    while (cur < len) {
        uint8_t labelLen = data[cur];

        if (labelLen == 0) {
            if (!jumped) consumed += 1;
            break;
        }

        if ((labelLen & 0xC0) == 0xC0) {
            if (cur + 1 >= len) return -1;
            uint16_t ptrOffset = ((static_cast<uint16_t>(labelLen) & 0x3F) << 8) | data[cur + 1];
            size_t target = dnsStart + ptrOffset;
            if (target >= len) return -1;
            if (!jumped) consumed += 2;
            jumped = true;

            QString suffix;
            int subResult = parseDnsName(data, len, dnsStart, target, suffix, depth + 1);
            if (subResult < 0) return -1;
            if (!out.isEmpty() && !out.endsWith('.')) out += '.';
            out += suffix;
            return consumed;
        }

        if (cur + 1 + labelLen > len) return -1;
        if (!out.isEmpty()) out += '.';
        out += QString::fromLatin1(reinterpret_cast<const char *>(data + cur + 1), labelLen);

        if (!jumped) consumed += 1 + labelLen;
        cur += 1 + labelLen;
    }

    return consumed;
}

QString DnsLayer::summary() const {
    bool isResponse = (flags & 0x8000) != 0;
    if (isResponse) {
        return QStringLiteral("DNS Response");
    }
    if (!questions.isEmpty()) {
        return QString("DNS Query: %1").arg(questions.first().name);
    }
    return QStringLiteral("DNS");
}

QList<ProtocolField> DnsLayer::fields() const {
    size_t off = m_headerOffset;
    QList<ProtocolField> result;

    result.append({"Transaction ID", QString("0x%1").arg(transactionId, 4, 16, QChar('0')),
                   off, 2, true, {}});
    result.append({"Flags", QString("0x%1").arg(flags, 4, 16, QChar('0')),
                   off + 2, 2, true, {}});
    result.append({"Questions", QString::number(questionCount), off + 4, 2, false, {}});
    result.append({"Answers", QString::number(answerCount), off + 6, 2, false, {}});

    for (int i = 0; i < questions.size(); ++i) {
        const auto &q = questions[i];
        result.append({QString("Query %1 Name").arg(i + 1),
                       q.name,
                       off, 0, true, {}});
    }

    for (int i = 0; i < answers.size(); ++i) {
        const auto &a = answers[i];
        result.append({QString("Answer %1").arg(i + 1),
                       QString("%1 -> %2 (type %3, TTL %4)")
                           .arg(a.name, a.rdata, dnsTypeName(a.type), QString::number(a.ttl)),
                       off, 0, true, {}});
    }

    return result;
}

bool DnsLayer::applyEdit(int fieldIndex, const QString &newValue,
                         uint8_t *rawPacket, size_t packetLen) {
    auto f = fields();
    if (fieldIndex < 0 || fieldIndex >= f.size()) return false;
    const auto &field = f[fieldIndex];
    if (!field.editable) return false;

    bool ok;
    size_t off = m_headerOffset;

    if (field.name == "Transaction ID") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        if (off + 2 > packetLen) return false;
        rawPacket[off]     = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 1] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    if (field.name == "Flags") {
        uint16_t val;
        if (newValue.startsWith("0x", Qt::CaseInsensitive))
            val = newValue.mid(2).toUShort(&ok, 16);
        else
            val = newValue.toUShort(&ok);
        if (!ok) return false;
        if (off + 4 > packetLen) return false;
        rawPacket[off + 2] = static_cast<uint8_t>(val >> 8);
        rawPacket[off + 3] = static_cast<uint8_t>(val & 0xFF);
        return true;
    }
    return false;
}

size_t DnsParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset + 12 > len) return 0;

    const uint8_t *hdr = data + offset;

    uint16_t flags = (static_cast<uint16_t>(hdr[2]) << 8) | hdr[3];
    uint8_t opcode = (flags >> 11) & 0x0F;
    if (opcode == 3 || opcode > 6) return 0;
    uint8_t rcode = flags & 0x0F;
    if (rcode > 11) return 0;

    uint16_t qdCount = (static_cast<uint16_t>(hdr[4]) << 8) | hdr[5];
    uint16_t anCount = (static_cast<uint16_t>(hdr[6]) << 8) | hdr[7];
    uint16_t nsCount = (static_cast<uint16_t>(hdr[8]) << 8) | hdr[9];
    uint16_t arCount = (static_cast<uint16_t>(hdr[10]) << 8) | hdr[11];
    if (qdCount + anCount + nsCount + arCount > 2048) return 0;

    bool isQuery = (flags & 0x8000) == 0;
    if (isQuery && opcode <= 2 && anCount > 0) return 0;

    auto layer = std::make_shared<DnsLayer>();
    layer->m_headerOffset = offset;
    layer->transactionId = (static_cast<uint16_t>(hdr[0]) << 8) | hdr[1];
    layer->flags = flags;
    layer->questionCount = qdCount;
    layer->answerCount = anCount;
    layer->authorityCount = nsCount;
    layer->additionalCount = arCount;

    size_t pos = offset + 12;

    for (uint16_t i = 0; i < layer->questionCount && pos < len; ++i) {
        DnsLayer::Question q;
        int consumed = parseDnsName(data, len, offset, pos, q.name);
        if (consumed <= 0) break;
        pos += consumed;
        if (pos + 4 > len) break;
        q.type = (static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1];
        q.cls  = (static_cast<uint16_t>(data[pos + 2]) << 8) | data[pos + 3];
        pos += 4;
        layer->questions.append(q);
    }

    auto parseRecords = [&](uint16_t count, QList<DnsLayer::Record> &out) {
        for (uint16_t i = 0; i < count && pos < len; ++i) {
            DnsLayer::Record r;
            int consumed = parseDnsName(data, len, offset, pos, r.name);
            if (consumed <= 0) break;
            pos += consumed;
            if (pos + 10 > len) break;
            r.type = (static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1];
            r.cls  = (static_cast<uint16_t>(data[pos + 2]) << 8) | data[pos + 3];
            r.ttl  = (static_cast<uint32_t>(data[pos + 4]) << 24) | (static_cast<uint32_t>(data[pos + 5]) << 16)
                   | (static_cast<uint32_t>(data[pos + 6]) << 8) | data[pos + 7];
            uint16_t rdLength = (static_cast<uint16_t>(data[pos + 8]) << 8) | data[pos + 9];
            pos += 10;

            if (rdLength > len - pos) break;

            if (r.type == 1 && rdLength == 4) {
                r.rdata = QString("%1.%2.%3.%4")
                    .arg(data[pos]).arg(data[pos + 1]).arg(data[pos + 2]).arg(data[pos + 3]);
            } else if (r.type == 28 && rdLength == 16) {
                QStringList parts;
                for (int j = 0; j < 16; j += 2) {
                    parts << QString("%1%2")
                        .arg(data[pos + j], 2, 16, QChar('0'))
                        .arg(data[pos + j + 1], 2, 16, QChar('0'));
                }
                r.rdata = parts.join(':');
            } else if (r.type == 5 || r.type == 2 || r.type == 12) {
                parseDnsName(data, len, offset, pos, r.rdata);
            } else if (r.type == 15 && rdLength >= 2) {
                uint16_t preference = (static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1];
                QString exchange;
                parseDnsName(data, len, offset, pos + 2, exchange);
                r.rdata = QString("%1 %2").arg(preference).arg(exchange);
            } else if (r.type == 6 && rdLength > 0) {
                QString mname, rname;
                size_t soaPos = pos;
                int c1 = parseDnsName(data, len, offset, soaPos, mname);
                if (c1 > 0) {
                    soaPos += c1;
                    int c2 = parseDnsName(data, len, offset, soaPos, rname);
                    if (c2 > 0 && soaPos + static_cast<size_t>(c2) + 20 <= pos + rdLength) {
                        soaPos += c2;
                        uint32_t serial = (static_cast<uint32_t>(data[soaPos]) << 24)
                                        | (static_cast<uint32_t>(data[soaPos + 1]) << 16)
                                        | (static_cast<uint32_t>(data[soaPos + 2]) << 8)
                                        | data[soaPos + 3];
                        r.rdata = QString("%1 %2 %3").arg(mname, rname, QString::number(serial));
                    } else {
                        r.rdata = QString("%1 bytes").arg(rdLength);
                    }
                } else {
                    r.rdata = QString("%1 bytes").arg(rdLength);
                }
            } else if (r.type == 16 && rdLength > 0) {
                QString txtData;
                size_t txtPos = pos;
                size_t txtEnd = pos + rdLength;
                while (txtPos < txtEnd) {
                    uint8_t txtLen = data[txtPos++];
                    if (txtPos + txtLen > txtEnd) break;
                    if (!txtData.isEmpty()) txtData += ' ';
                    txtData += QString::fromLatin1(reinterpret_cast<const char *>(data + txtPos), txtLen);
                    txtPos += txtLen;
                }
                r.rdata = txtData;
            } else if (r.type == 33 && rdLength >= 6) {
                uint16_t priority = (static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1];
                uint16_t weight = (static_cast<uint16_t>(data[pos + 2]) << 8) | data[pos + 3];
                uint16_t port = (static_cast<uint16_t>(data[pos + 4]) << 8) | data[pos + 5];
                QString target;
                parseDnsName(data, len, offset, pos + 6, target);
                r.rdata = QString("%1 %2 %3 %4").arg(priority).arg(weight).arg(port).arg(target);
            } else {
                r.rdata = QString("%1 bytes").arg(rdLength);
            }

            pos += rdLength;
            out.append(r);
        }
    };

    parseRecords(layer->answerCount, layer->answers);
    parseRecords(layer->authorityCount, layer->authorities);
    parseRecords(layer->additionalCount, layer->additionals);

    layer->m_headerLength = pos - offset;
    packet.protocol = QStringLiteral("DNS");
    packet.protocolFlags |= Packet::kProtoDNS;
    packet.layers.push_back(layer);
    return 0;
}
