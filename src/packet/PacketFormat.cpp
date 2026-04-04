#include "PacketFormat.h"
#include "parsers/Http2Parser.h"
#include "utils/Limits.h"
#include <QFile>
#include <QTextStream>
#include <QRegularExpression>
#include <QHostAddress>
#include <windivert.h>
#include <cstring>

static bool isBuildableLayer(const QString &name) {
    return name == "IPv4" || name == "IPv6" ||
           name == "TCP"  || name == "UDP"  || name == "ICMP";
}

namespace PacketFormat {

static QString cleanFieldValue(const QString &fieldName, const QString &displayVal,
                                const QList<ProtocolField> &subFields) {
    if (fieldName == "Flags" && !subFields.isEmpty()) {
        QStringList setFlags;
        for (const auto &sub : subFields) {
            if (sub.displayValue == "1") {
                QString name = sub.name;
                if (name.contains("Don't Fragment")) name = "DF";
                else if (name.contains("More Fragments")) name = "MF";
                else if (name == "Reserved") name = "RSV";
                setFlags << name;
            }
        }
        return setFlags.isEmpty() ? "none" : setFlags.join(" ");
    }

    if (displayVal.contains(" bytes")) {
        QRegularExpression re("^(\\d+)");
        auto m = re.match(displayVal);
        if (m.hasMatch()) return m.captured(1);
    }

    if (fieldName == "Protocol" || fieldName == "Next Header") {
        QRegularExpression re("\\((\\d+)\\)");
        auto m = re.match(displayVal);
        if (m.hasMatch()) return m.captured(1);
    }

    if (fieldName == "Type") {
        QRegularExpression re("^(\\d+)");
        auto m = re.match(displayVal);
        if (m.hasMatch()) return m.captured(1);
    }

    return displayVal;
}

static bool isComputedField(const QString &layerName, const QString &fieldName) {
    if (fieldName.contains("Checksum")) return true;
    if (layerName == "IPv4" && fieldName == "Total Length") return true;
    if (layerName == "IPv6" && fieldName == "Payload Length") return true;
    if (layerName == "UDP" && fieldName == "Length") return true;
    return false;
}

static void parseIpv4Addr(const QString &s, uint8_t *out) {
    QStringList parts = s.split('.');
    if (parts.size() == 4) {
        for (int i = 0; i < 4; ++i) {
            bool ok;
            int val = parts[i].toInt(&ok);
            if (!ok || val < 0 || val > 255) { memset(out, 0, 4); return; }
            out[i] = static_cast<uint8_t>(val);
        }
    }
}

static void parseIpv6Addr(const QString &s, uint8_t *out) {
    std::memset(out, 0, 16);
    QHostAddress addr(s);
    if (!addr.isNull()) {
        Q_IPV6ADDR a = addr.toIPv6Address();
        std::memcpy(out, &a, 16);
    }
}

static uint8_t parseTcpFlags(const QString &s) {
    bool ok;
    int val = s.toInt(&ok);
    if (ok) return static_cast<uint8_t>(val);
    if (s.startsWith("0x", Qt::CaseInsensitive)) {
        val = s.mid(2).toInt(&ok, 16);
        if (ok) return static_cast<uint8_t>(val);
    }
    uint8_t flags = 0;
    if (s.contains("FIN", Qt::CaseInsensitive)) flags |= 0x01;
    if (s.contains("SYN", Qt::CaseInsensitive)) flags |= 0x02;
    if (s.contains("RST", Qt::CaseInsensitive)) flags |= 0x04;
    if (s.contains("PSH", Qt::CaseInsensitive)) flags |= 0x08;
    if (s.contains("ACK", Qt::CaseInsensitive)) flags |= 0x10;
    if (s.contains("URG", Qt::CaseInsensitive)) flags |= 0x20;
    return flags;
}

static uint16_t parseU16(const QString &s) {
    bool ok;
    if (s.startsWith("0x", Qt::CaseInsensitive))
        return static_cast<uint16_t>(s.mid(2).toUInt(&ok, 16));
    return static_cast<uint16_t>(s.toUInt(&ok));
}

static uint32_t parseU32(const QString &s) {
    bool ok;
    if (s.startsWith("0x", Qt::CaseInsensitive))
        return s.mid(2).toUInt(&ok, 16);
    return s.toUInt(&ok);
}

static void appendTextPayload(QString &text, const QByteArray &data) {
    text.reserve(text.size() + data.size() * 5 + 32);
    text += "Payload {\n";
    text += "@text\n";
    int lastNl = -1;
    for (int i = data.size() - 1; i >= 0; --i) {
        if (static_cast<uint8_t>(data[i]) == 0x0A) { lastNl = i; break; }
    }
    for (int i = 0; i < data.size(); ++i) {
        uint8_t c = static_cast<uint8_t>(data[i]);
        if (c == '\n' && i != lastNl) {
            text += '\n';
        } else if (c >= 0x20 && c <= 0x7E) {
            text += QChar(c);
        } else if (c == '\t') {
            text += '\t';
        } else {
            text += QString("\\x%1").arg(c, 2, 16, QChar('0'));
        }
    }
    if (!text.endsWith('\n'))
        text += '\n';
    text += "}\n";
}


QString serialize(const Packet &packet) {
    QString text;
    text.reserve(256 + packet.rawData.size() * 5);
    text += QString("@direction %1\n\n").arg(packet.outbound ? "outbound" : "inbound");

    bool hasBuildableLayers = false;
    for (const auto &layer : packet.layers) {
        if (isBuildableLayer(layer->name())) { hasBuildableLayers = true; break; }
    }

    if (!hasBuildableLayers && packet.isSynthetic) {
        text += "IPv4 {\n";
        text += QString("    Source IP       : %1\n").arg(packet.srcIp.isEmpty() ? "0.0.0.0" : packet.srcIp);
        text += QString("    Destination IP  : %1\n").arg(packet.dstIp.isEmpty() ? "0.0.0.0" : packet.dstIp);
        text += "    TTL             : 64\n";
        text += "    Protocol        : 6\n";
        text += "    Total Length    : auto\n";
        text += "    Checksum        : auto\n";
        text += "}\n\n";

        text += "TCP {\n";
        text += QString("    Source Port      : %1\n").arg(packet.srcPort);
        text += QString("    Destination Port : %1\n").arg(packet.dstPort);
        text += "    Sequence Number  : 0\n";
        text += "    Ack Number       : 0\n";
        text += "    Flags            : PSH ACK\n";
        text += "    Window Size      : 65535\n";
        text += "    Checksum         : auto\n";
        text += "}\n\n";

        bool hasH2Layers = false;
        for (const auto &layer : packet.layers) {
            if (dynamic_cast<Http2Layer *>(layer.get())) {
                hasH2Layers = true;
                break;
            }
        }

        if (hasH2Layers) {
            text += "Payload {\n@text\n";
            for (const auto &layer : packet.layers) {
                auto *h2 = dynamic_cast<Http2Layer *>(layer.get());
                if (!h2) continue;
                if (!h2->headers.isEmpty()) {
                    for (const auto &hdr : h2->headers)
                        text += hdr.first + ": " + hdr.second + "\n";
                    text += "\n";
                } else {
                    QString fname = Http2Layer::frameTypeName(h2->frameType);
                    if (h2->payloadLength > 0)
                        text += QString("[%1 frame, %2 bytes]\n\n").arg(fname).arg(h2->payloadLength);
                    else
                        text += QString("[%1 frame]\n\n").arg(fname);
                }
            }
            text += "}\n";
        } else if (!packet.rawData.isEmpty()) {
            appendTextPayload(text, packet.rawData);
        }

        return text;
    }

    for (const auto &layer : packet.layers) {
        QString layerName = layer->name();

        if (!isBuildableLayer(layerName)) continue;

        text += layerName + " {\n";

        auto fieldList = layer->fields();
        int maxLen = 0;
        for (const auto &f : fieldList)
            maxLen = qMax(maxLen, f.name.length());

        for (const auto &field : fieldList) {
            QString val = cleanFieldValue(field.name, field.displayValue, field.subFields);
            if (isComputedField(layerName, field.name))
                val = "auto";
            text += QString("    %1 : %2\n")
                        .arg(field.name, -maxLen)
                        .arg(val);
        }

        text += "}\n\n";
    }

    if (!packet.layers.empty()) {
        size_t payloadStart = 0;
        for (const auto &layer : packet.layers) {
            if (isBuildableLayer(layer->name()))
                payloadStart = layer->headerOffset() + layer->headerLength();
        }
        if (payloadStart < static_cast<size_t>(packet.rawData.size())) {
            QByteArray payload = packet.rawData.mid(static_cast<int>(payloadStart));
            appendTextPayload(text, payload);
        }
    }

    return text;
}

QString newTemplate(const QString &networkLayer, const QString &transportLayer) {
    QString text;
    text += "@direction outbound\n\n";

    if (networkLayer == "IPv4") {
        text += "IPv4 {\n";
        text += "    Source IP       : 0.0.0.0\n";
        text += "    Destination IP  : 0.0.0.0\n";
        text += "    TTL             : 64\n";
        if (transportLayer == "TCP")       text += "    Protocol        : 6\n";
        else if (transportLayer == "UDP")  text += "    Protocol        : 17\n";
        else if (transportLayer == "ICMP") text += "    Protocol        : 1\n";
        else                               text += "    Protocol        : 6\n";
        text += "    Total Length    : auto\n";
        text += "    Checksum        : auto\n";
        text += "}\n\n";
    } else if (networkLayer == "IPv6") {
        text += "IPv6 {\n";
        text += "    Source IP       : ::1\n";
        text += "    Destination IP  : ::1\n";
        text += "    Hop Limit       : 64\n";
        if (transportLayer == "TCP")       text += "    Next Header     : 6\n";
        else if (transportLayer == "UDP")  text += "    Next Header     : 17\n";
        else                               text += "    Next Header     : 58\n";
        text += "    Payload Length  : auto\n";
        text += "}\n\n";
    }

    if (transportLayer == "TCP") {
        text += "TCP {\n";
        text += "    Source Port      : 12345\n";
        text += "    Destination Port : 80\n";
        text += "    Sequence Number  : 0\n";
        text += "    Ack Number       : 0\n";
        text += "    Flags            : SYN\n";
        text += "    Window Size      : 65535\n";
        text += "    Checksum         : auto\n";
        text += "}\n\n";
    } else if (transportLayer == "UDP") {
        text += "UDP {\n";
        text += "    Source Port      : 12345\n";
        text += "    Destination Port : 53\n";
        text += "    Length           : auto\n";
        text += "    Checksum         : auto\n";
        text += "}\n\n";
    } else if (transportLayer == "ICMP") {
        text += "ICMP {\n";
        text += "    Type            : 8\n";
        text += "    Code            : 0\n";
        text += "    Checksum        : auto\n";
        text += "    Rest of Header  : 0x00000000\n";
        text += "}\n\n";
    }

    text += "Payload {\n";
    text += "}\n";

    return text;
}

BuildResult build(const QString &text) {
    BuildResult result;

    struct Section {
        QString name;
        QMap<QString, QString> fields;
        QByteArray rawPayload;
    };
    QList<Section> sections;
    Section *currentSection = nullptr;
    bool inPayloadHex = false;
    bool inPayloadText = false;

    auto decodeEscapes = [](const QString &s) -> QByteArray {
        QByteArray out;
        out.reserve(s.size());
        int i = 0;
        while (i < s.size()) {
            if (i + 3 < s.size() && s[i] == '\\' && s[i + 1] == 'x') {
                bool ok;
                uint8_t byte = static_cast<uint8_t>(s.mid(i + 2, 2).toUInt(&ok, 16));
                if (ok) {
                    out.append(static_cast<char>(byte));
                    i += 4;
                    continue;
                }
            }
            out.append(s[i].toLatin1());
            ++i;
        }
        return out;
    };

    QStringList lines = text.split('\n');
    for (int lineIdx = 0; lineIdx < lines.size(); ++lineIdx) {
        const QString &rawLine = lines[lineIdx];

        if (inPayloadText && currentSection) {
            QString stripped = rawLine.trimmed();
            if (stripped == "}") {
                if (!currentSection->rawPayload.isEmpty()
                    && currentSection->rawPayload.endsWith('\n'))
                    currentSection->rawPayload.chop(1);
                currentSection = nullptr;
                inPayloadText = false;
                inPayloadHex = false;
                continue;
            }
            currentSection->rawPayload.append(decodeEscapes(rawLine));
            currentSection->rawPayload.append('\n');
            if (currentSection->rawPayload.size() > Limits::Capture::kMaxPacketSize) {
                result.error = QString("Payload exceeds maximum size of %1 bytes").arg(Limits::Capture::kMaxPacketSize);
                return result;
            }
            continue;
        }

        QString line = rawLine.trimmed();

        if (line.isEmpty()) continue;
        if (line.startsWith("//")) continue;

        if (line.startsWith("@direction")) {
            QString dir = line.mid(10).trimmed();
            result.outbound = (dir == "outbound");
            continue;
        }

        if (line.endsWith("{")) {
            QString name = line.left(line.length() - 1).trimmed();
            sections.append({name, {}, {}});
            currentSection = &sections.last();
            inPayloadHex = (name == "Payload");
            inPayloadText = false;
            continue;
        }

        if (line == "}") {
            currentSection = nullptr;
            inPayloadHex = false;
            inPayloadText = false;
            continue;
        }

        if (!currentSection) continue;

        if (inPayloadHex && line == "@text") {
            inPayloadText = true;
            currentSection->rawPayload.clear();
            continue;
        }

        if (inPayloadHex) {
            QString hexStr = line;
            int commentIdx = hexStr.indexOf("//");
            if (commentIdx >= 0)
                hexStr = hexStr.left(commentIdx);
            hexStr = hexStr.trimmed();

            if (!hexStr.isEmpty() && !hexStr.contains(':')) {
                hexStr.remove(' ');
                if (!hexStr.isEmpty()) {
                    for (int ci = 0; ci < hexStr.size(); ++ci) {
                        QChar c = hexStr[ci];
                        if (!c.isDigit() && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F')) {
                            result.error = QString("Invalid hex character '%1' in payload").arg(c);
                            return result;
                        }
                    }
                    if (hexStr.size() % 2 != 0) {
                        result.error = QStringLiteral("Odd number of hex digits in payload");
                        return result;
                    }
                    currentSection->rawPayload.append(QByteArray::fromHex(hexStr.toLatin1()));
                }
                if (currentSection->rawPayload.size() > Limits::Capture::kMaxPacketSize) {
                    result.error = QString("Payload exceeds maximum size of %1 bytes").arg(Limits::Capture::kMaxPacketSize);
                    return result;
                }
                continue;
            }
        }

        int colonIdx = line.indexOf(':');
        if (colonIdx > 0) {
            QString key = line.left(colonIdx).trimmed();
            QString val = line.mid(colonIdx + 1).trimmed();
            int commentIdx = val.indexOf("//");
            if (commentIdx >= 0) val = val.left(commentIdx).trimmed();
            currentSection->fields[key] = val;
        }
    }

    bool hasIPv4 = false, hasIPv6 = false;
    bool hasTCP = false, hasUDP = false, hasICMP = false;
    Section *ipSection = nullptr, *transSection = nullptr, *payloadSection = nullptr;

    for (auto &sec : sections) {
        if (sec.name == "IPv4")    { hasIPv4 = true; ipSection = &sec; }
        if (sec.name == "IPv6")    { hasIPv6 = true; ipSection = &sec; }
        if (sec.name == "TCP")     { hasTCP = true; transSection = &sec; }
        if (sec.name == "UDP")     { hasUDP = true; transSection = &sec; }
        if (sec.name == "ICMP")    { hasICMP = true; transSection = &sec; }
        if (sec.name == "Payload") { payloadSection = &sec; }
    }

    if (!hasIPv4 && !hasIPv6) {
        result.error = "No IPv4 or IPv6 section found";
        return result;
    }

    auto getField = [](const Section *sec, const QString &key, const QString &def = "") -> QString {
        if (!sec) return def;
        return sec->fields.value(key, def);
    };
    auto isAuto = [](const QString &v) { return v == "auto" || v.isEmpty(); };

    QByteArray payload;
    if (payloadSection) {
        payload = payloadSection->rawPayload;
        QString hexField = getField(payloadSection, "hex");
        if (!hexField.isEmpty()) {
            hexField.remove(' ');
            payload.append(QByteArray::fromHex(hexField.toLatin1()));
        }
        QString textField = getField(payloadSection, "text");
        if (!textField.isEmpty())
            payload.append(textField.toUtf8());
        if (payload.size() > Limits::Capture::kMaxPacketSize) {
            result.error = QString("Payload exceeds maximum size of %1 bytes").arg(Limits::Capture::kMaxPacketSize);
            return result;
        }
    }

    uint8_t proto = 0;
    if (hasTCP) proto = 6;
    else if (hasUDP) proto = 17;
    else if (hasICMP) proto = 1;

    QByteArray transportHeader;

    if (hasTCP && transSection) {
        transportHeader.resize(20, '\0');
        auto *t = reinterpret_cast<uint8_t *>(transportHeader.data());
        uint16_t sp = parseU16(getField(transSection, "Source Port", "0"));
        uint16_t dp = parseU16(getField(transSection, "Destination Port", "0"));
        uint32_t seq = parseU32(getField(transSection, "Sequence Number", "0"));
        uint32_t ack = parseU32(getField(transSection, "Ack Number", "0"));
        uint8_t flags = parseTcpFlags(getField(transSection, "Flags", "0"));
        uint16_t win = parseU16(getField(transSection, "Window Size", "65535"));
        t[0] = sp >> 8; t[1] = sp & 0xFF;
        t[2] = dp >> 8; t[3] = dp & 0xFF;
        t[4] = (seq >> 24); t[5] = (seq >> 16) & 0xFF;
        t[6] = (seq >> 8) & 0xFF; t[7] = seq & 0xFF;
        t[8] = (ack >> 24); t[9] = (ack >> 16) & 0xFF;
        t[10] = (ack >> 8) & 0xFF; t[11] = ack & 0xFF;
        t[12] = 0x50;
        t[13] = flags;
        t[14] = win >> 8; t[15] = win & 0xFF;
    } else if (hasUDP && transSection) {
        transportHeader.resize(8, '\0');
        auto *t = reinterpret_cast<uint8_t *>(transportHeader.data());
        uint16_t sp = parseU16(getField(transSection, "Source Port", "0"));
        uint16_t dp = parseU16(getField(transSection, "Destination Port", "0"));
        t[0] = sp >> 8; t[1] = sp & 0xFF;
        t[2] = dp >> 8; t[3] = dp & 0xFF;
    } else if (hasICMP && transSection) {
        transportHeader.resize(8, '\0');
        auto *t = reinterpret_cast<uint8_t *>(transportHeader.data());
        t[0] = static_cast<uint8_t>(getField(transSection, "Type", "8").toInt());
        t[1] = static_cast<uint8_t>(getField(transSection, "Code", "0").toInt());
        uint32_t rest = parseU32(getField(transSection, "Rest of Header", "0"));
        t[4] = (rest >> 24); t[5] = (rest >> 16) & 0xFF;
        t[6] = (rest >> 8) & 0xFF; t[7] = rest & 0xFF;
    }

    QByteArray pkt;

    if (hasIPv4 && ipSection) {
        QString protoStr = getField(ipSection, "Protocol");
        if (!protoStr.isEmpty() && !isAuto(protoStr))
            proto = static_cast<uint8_t>(protoStr.toInt());

        QByteArray ipHeader(20, '\0');
        auto *ip = reinterpret_cast<uint8_t *>(ipHeader.data());
        ip[0] = 0x45;
        ip[1] = static_cast<uint8_t>(getField(ipSection, "Type of Service", "0").toInt());
        uint16_t ident = parseU16(getField(ipSection, "Identification", "0"));
        ip[4] = ident >> 8; ip[5] = ident & 0xFF;
        QString flagsStr = getField(ipSection, "Flags", "DF");
        uint8_t ipFlags = 0;
        if (flagsStr.contains("DF")) ipFlags |= 0x02;
        if (flagsStr.contains("MF")) ipFlags |= 0x01;
        ip[6] = static_cast<uint8_t>(ipFlags << 5);
        ip[8] = static_cast<uint8_t>(getField(ipSection, "TTL", "64").toInt());
        ip[9] = proto;
        parseIpv4Addr(getField(ipSection, "Source IP", "0.0.0.0"), ip + 12);
        parseIpv4Addr(getField(ipSection, "Destination IP", "0.0.0.0"), ip + 16);

        pkt.append(ipHeader);
    } else if (hasIPv6 && ipSection) {
        QString nhStr = getField(ipSection, "Next Header");
        if (!nhStr.isEmpty() && !isAuto(nhStr))
            proto = static_cast<uint8_t>(nhStr.toInt());

        QByteArray ipHeader(40, '\0');
        auto *ip = reinterpret_cast<uint8_t *>(ipHeader.data());
        uint8_t tc = static_cast<uint8_t>(getField(ipSection, "Traffic Class", "0").toInt());
        uint32_t fl = parseU32(getField(ipSection, "Flow Label", "0"));
        ip[0] = 0x60 | ((tc >> 4) & 0x0F);
        ip[1] = ((tc & 0x0F) << 4) | ((fl >> 16) & 0x0F);
        ip[2] = (fl >> 8) & 0xFF;
        ip[3] = fl & 0xFF;
        ip[6] = proto;
        ip[7] = static_cast<uint8_t>(getField(ipSection, "Hop Limit", "64").toInt());
        parseIpv6Addr(getField(ipSection, "Source IP", "::1"), ip + 8);
        parseIpv6Addr(getField(ipSection, "Destination IP", "::1"), ip + 24);

        pkt.append(ipHeader);
    }

    pkt.append(transportHeader);
    pkt.append(payload);

    if (!pkt.isEmpty()) {
        auto *raw = reinterpret_cast<uint8_t *>(pkt.data());
        size_t len = static_cast<size_t>(pkt.size());

        if (hasIPv4 && len >= 20) {
            uint16_t totalLen = static_cast<uint16_t>(len);
            raw[2] = totalLen >> 8; raw[3] = totalLen & 0xFF;
            if (hasUDP) {
                uint16_t udpLen = static_cast<uint16_t>(len - 20);
                raw[24] = udpLen >> 8; raw[25] = udpLen & 0xFF;
            }
        }
        if (hasIPv6 && len >= 40) {
            uint16_t payLen = static_cast<uint16_t>(len - 40);
            raw[4] = payLen >> 8; raw[5] = payLen & 0xFF;
        }

        WinDivertHelperCalcChecksums(raw, static_cast<UINT>(len), nullptr, 0);
    }

    result.rawData = pkt;
    result.valid = !pkt.isEmpty();
    return result;
}

bool saveToFile(const QString &path, const QString &text) {
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text))
        return false;
    QTextStream out(&file);
    out << text;
    return true;
}

QString loadFromFile(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
        return {};
    return QTextStream(&file).readAll();
}

}
