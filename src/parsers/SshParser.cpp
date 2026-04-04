#include "SshParser.h"
#include <cstring>

static constexpr size_t kMaxBannerLen = 255;
static constexpr uint32_t kMinPacketLength = 5;
static constexpr uint32_t kMaxPacketLength = 262144;

static inline uint32_t read32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

static bool isKnownMessageType(uint8_t type) {
    if (type >= 1 && type <= 7) return true;
    if (type >= 20 && type <= 21) return true;
    if (type >= 30 && type <= 34) return true;
    if (type >= 50 && type <= 53) return true;
    if (type == 60) return true;
    if (type >= 80 && type <= 82) return true;
    if (type >= 90 && type <= 100) return true;
    return false;
}

static QString sshMessageTypeName(uint8_t type) {
    switch (type) {
        case 1:  return QStringLiteral("Disconnect");
        case 2:  return QStringLiteral("Ignore");
        case 3:  return QStringLiteral("Unimplemented");
        case 4:  return QStringLiteral("Debug");
        case 5:  return QStringLiteral("Service Request");
        case 6:  return QStringLiteral("Service Accept");
        case 7:  return QStringLiteral("EXT Info");
        case 20: return QStringLiteral("Key Exchange Init");
        case 21: return QStringLiteral("New Keys");
        case 30: return QStringLiteral("KEX DH Init");
        case 31: return QStringLiteral("KEX DH Reply");
        case 32: return QStringLiteral("KEX DH GEX Request Old");
        case 33: return QStringLiteral("KEX DH GEX Group");
        case 34: return QStringLiteral("KEX DH GEX Init");
        case 50: return QStringLiteral("User Auth Request");
        case 51: return QStringLiteral("User Auth Failure");
        case 52: return QStringLiteral("User Auth Success");
        case 53: return QStringLiteral("User Auth Banner");
        case 60: return QStringLiteral("User Auth PK OK");
        case 80: return QStringLiteral("Global Request");
        case 81: return QStringLiteral("Request Success");
        case 82: return QStringLiteral("Request Failure");
        case 90: return QStringLiteral("Channel Open");
        case 91: return QStringLiteral("Channel Open Confirmation");
        case 92: return QStringLiteral("Channel Open Failure");
        case 93: return QStringLiteral("Channel Window Adjust");
        case 94: return QStringLiteral("Channel Data");
        case 95: return QStringLiteral("Channel Extended Data");
        case 96: return QStringLiteral("Channel EOF");
        case 97: return QStringLiteral("Channel Close");
        case 98: return QStringLiteral("Channel Request");
        case 99: return QStringLiteral("Channel Success");
        case 100: return QStringLiteral("Channel Failure");
        default: return QString("Unknown (%1)").arg(type);
    }
}

static QString disconnectReasonName(uint32_t code) {
    switch (code) {
        case 1:  return QStringLiteral("Host Not Allowed");
        case 2:  return QStringLiteral("Protocol Error");
        case 3:  return QStringLiteral("Key Exchange Failed");
        case 4:  return QStringLiteral("Reserved");
        case 5:  return QStringLiteral("MAC Error");
        case 6:  return QStringLiteral("Compression Error");
        case 7:  return QStringLiteral("Service Not Available");
        case 8:  return QStringLiteral("Protocol Version Not Supported");
        case 9:  return QStringLiteral("Host Key Not Verifiable");
        case 10: return QStringLiteral("Connection Lost");
        case 11: return QStringLiteral("By Application");
        case 12: return QStringLiteral("Too Many Connections");
        case 13: return QStringLiteral("Auth Cancelled By User");
        case 14: return QStringLiteral("No More Auth Methods");
        case 15: return QStringLiteral("Illegal User Name");
        default: return QString("Unknown (%1)").arg(code);
    }
}

static bool parseNameList(const uint8_t *data, size_t len, size_t &pos, QStringList &out) {
    if (pos + 4 > len) return false;
    uint32_t listLen = read32(data + pos);
    pos += 4;
    if (listLen > len - pos) return false;
    if (listLen > 0) {
        QString raw = QString::fromLatin1(reinterpret_cast<const char *>(data + pos),
                                          static_cast<int>(listLen));
        out = raw.split(',', Qt::SkipEmptyParts);
    }
    pos += listLen;
    return true;
}

static bool parseSshString(const uint8_t *data, size_t len, size_t &pos, QString &out) {
    if (pos + 4 > len) return false;
    uint32_t strLen = read32(data + pos);
    pos += 4;
    if (strLen > len - pos) return false;
    out = QString::fromUtf8(reinterpret_cast<const char *>(data + pos),
                            static_cast<int>(strLen));
    pos += strLen;
    return true;
}

static size_t parseBanner(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    size_t available = len - offset;
    const char *text = reinterpret_cast<const char *>(data + offset);

    size_t lineEnd = 0;
    while (lineEnd < available && lineEnd < kMaxBannerLen && text[lineEnd] != '\n')
        ++lineEnd;

    if (lineEnd >= available || lineEnd < 7)
        return 0;

    size_t contentEnd = lineEnd;
    if (contentEnd > 0 && text[contentEnd - 1] == '\r')
        --contentEnd;

    size_t consumed = lineEnd + 1;

    const char *afterSsh = text + 4;
    size_t remaining = contentEnd - 4;

    const char *secondDash = static_cast<const char *>(std::memchr(afterSsh, '-', remaining));
    if (!secondDash)
        return 0;

    auto layer = std::make_shared<SshLayer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = consumed;
    layer->packetType = SshLayer::PacketType::Banner;

    size_t verLen = static_cast<size_t>(secondDash - afterSsh);
    layer->protoVersion = QString::fromLatin1(afterSsh, static_cast<int>(verLen));

    const char *swStart = secondDash + 1;
    size_t swRemaining = contentEnd - (static_cast<size_t>(swStart - text));

    const char *space = static_cast<const char *>(std::memchr(swStart, ' ', swRemaining));
    if (space) {
        size_t swLen = static_cast<size_t>(space - swStart);
        layer->softwareVersion = QString::fromLatin1(swStart, static_cast<int>(swLen));
        size_t commentsStart = swLen + 1;
        if (commentsStart < swRemaining)
            layer->comments = QString::fromLatin1(swStart + commentsStart,
                                                  static_cast<int>(swRemaining - commentsStart));
    } else {
        layer->softwareVersion = QString::fromLatin1(swStart, static_cast<int>(swRemaining));
    }

    packet.protocol = QStringLiteral("SSH");
    packet.protocolFlags |= Packet::kProtoSSH;
    packet.layers.push_back(layer);
    return 0;
}

static size_t parseBinaryPacket(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    size_t available = len - offset;
    if (available < 6) return 0;

    const uint8_t *hdr = data + offset;
    uint32_t pktLen = read32(hdr);

    if (pktLen < kMinPacketLength || pktLen > kMaxPacketLength)
        return 0;

    auto layer = std::make_shared<SshLayer>();
    layer->m_headerOffset = offset;
    layer->packetLength = pktLen;
    layer->paddingLength = hdr[4];
    layer->messageType = hdr[5];

    size_t totalLen = 4 + pktLen;
    if (totalLen > available)
        totalLen = available;
    layer->m_headerLength = totalLen;

    if (!isKnownMessageType(layer->messageType)) {
        bool alreadySsh = (packet.protocolFlags & Packet::kProtoSSH) != 0;
        bool onSshPort = (packet.srcPort == 22 || packet.dstPort == 22);
        if (!alreadySsh && !onSshPort)
            return 0;
        layer->packetType = SshLayer::PacketType::Encrypted;
        packet.protocol = QStringLiteral("SSH");
        packet.protocolFlags |= Packet::kProtoSSH;
        packet.layers.push_back(layer);
        return 0;
    }

    layer->packetType = SshLayer::PacketType::BinaryUnencrypted;

    if (layer->messageType == 20 && available >= 28) {
        size_t pos = offset + 6 + 16;
        parseNameList(data, len, pos, layer->kexAlgorithms);
        parseNameList(data, len, pos, layer->serverHostKeyAlgorithms);
        parseNameList(data, len, pos, layer->encClientToServer);
        parseNameList(data, len, pos, layer->encServerToClient);
        parseNameList(data, len, pos, layer->macClientToServer);
        parseNameList(data, len, pos, layer->macServerToClient);
        parseNameList(data, len, pos, layer->compClientToServer);
        parseNameList(data, len, pos, layer->compServerToClient);
    }

    if (layer->messageType == 1 && available >= 10) {
        size_t pos = offset + 6;
        layer->disconnectReasonCode = read32(data + pos);
        pos += 4;
        parseSshString(data, len, pos, layer->disconnectDescription);
    }

    packet.protocol = QStringLiteral("SSH");
    packet.protocolFlags |= Packet::kProtoSSH;
    packet.layers.push_back(layer);
    return 0;
}

QString SshLayer::summary() const {
    switch (packetType) {
    case PacketType::Banner:
        return QString("SSH Banner %1 %2").arg(protoVersion, softwareVersion);
    case PacketType::BinaryUnencrypted:
        return QString("SSH %1").arg(sshMessageTypeName(messageType));
    case PacketType::Encrypted:
        return QStringLiteral("SSH Encrypted Data");
    }
    return QStringLiteral("SSH");
}

QList<ProtocolField> SshLayer::fields() const {
    QList<ProtocolField> result;

    if (packetType == PacketType::Banner) {
        result.append({"Protocol Version", protoVersion,
                       m_headerOffset, 0, true, {}});
        result.append({"Software Version", softwareVersion,
                       m_headerOffset, 0, true, {}});
        if (!comments.isEmpty())
            result.append({"Comments", comments,
                           m_headerOffset, 0, true, {}});
        return result;
    }

    result.append({"Packet Length", QString::number(packetLength),
                   m_headerOffset, 4, false, {}});
    result.append({"Padding Length", QString::number(paddingLength),
                   m_headerOffset + 4, 1, false, {}});

    if (packetType == PacketType::Encrypted) {
        result.append({"Data", QStringLiteral("Encrypted"),
                       m_headerOffset + 5, 0, false, {}});
        return result;
    }

    result.append({"Message Type", QString("%1 (%2)")
                   .arg(sshMessageTypeName(messageType)).arg(messageType),
                   m_headerOffset + 5, 1, false, {}});

    if (messageType == 20) {
        QList<ProtocolField> subs;
        subs.append({"KEX Algorithms", kexAlgorithms.join(", "), 0, 0, false, {}});
        subs.append({"Host Key Algorithms", serverHostKeyAlgorithms.join(", "), 0, 0, false, {}});
        subs.append({"Encryption (C->S)", encClientToServer.join(", "), 0, 0, false, {}});
        subs.append({"Encryption (S->C)", encServerToClient.join(", "), 0, 0, false, {}});
        subs.append({"MAC (C->S)", macClientToServer.join(", "), 0, 0, false, {}});
        subs.append({"MAC (S->C)", macServerToClient.join(", "), 0, 0, false, {}});
        subs.append({"Compression (C->S)", compClientToServer.join(", "), 0, 0, false, {}});
        subs.append({"Compression (S->C)", compServerToClient.join(", "), 0, 0, false, {}});
        result.append({"Key Exchange Init", QString(), m_headerOffset + 6, 0, false, subs});
    }

    if (messageType == 1) {
        result.append({"Reason Code",
                       QString("%1 (%2)").arg(disconnectReasonName(disconnectReasonCode))
                                         .arg(disconnectReasonCode),
                       m_headerOffset + 6, 4, false, {}});
        if (!disconnectDescription.isEmpty())
            result.append({"Description", disconnectDescription,
                           m_headerOffset + 10, 0, false, {}});
    }

    return result;
}

bool SshLayer::applyEdit(int, const QString &, uint8_t *, size_t) {
    return false;
}

size_t SshParser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    if (offset >= len) return 0;

    size_t available = len - offset;
    if (available < 4) return 0;

    if (data[offset] == 'S' && data[offset + 1] == 'S' &&
        data[offset + 2] == 'H' && data[offset + 3] == '-')
        return parseBanner(data, len, offset, packet);

    return parseBinaryPacket(data, len, offset, packet);
}
