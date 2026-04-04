#include "Smb2Parser.h"
#include <cstring>

static inline uint16_t rd16le(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t rd32le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t rd64le(const uint8_t *p) {
    return static_cast<uint64_t>(rd32le(p))
         | (static_cast<uint64_t>(rd32le(p + 4)) << 32);
}

static inline uint32_t rd24be(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 16)
         | (static_cast<uint32_t>(p[1]) << 8)
         | static_cast<uint32_t>(p[2]);
}

static QString commandName(uint16_t cmd) {
    switch (cmd) {
    case 0:  return QStringLiteral("Negotiate");
    case 1:  return QStringLiteral("Session Setup");
    case 2:  return QStringLiteral("Logoff");
    case 3:  return QStringLiteral("Tree Connect");
    case 4:  return QStringLiteral("Tree Disconnect");
    case 5:  return QStringLiteral("Create");
    case 6:  return QStringLiteral("Close");
    case 7:  return QStringLiteral("Flush");
    case 8:  return QStringLiteral("Read");
    case 9:  return QStringLiteral("Write");
    case 10: return QStringLiteral("Lock");
    case 11: return QStringLiteral("Ioctl");
    case 12: return QStringLiteral("Cancel");
    case 13: return QStringLiteral("Echo");
    case 14: return QStringLiteral("Query Directory");
    case 15: return QStringLiteral("Change Notify");
    case 16: return QStringLiteral("Query Info");
    case 17: return QStringLiteral("Set Info");
    case 18: return QStringLiteral("Oplock Break");
    default: return QString("Unknown (0x%1)").arg(cmd, 4, 16, QChar('0'));
    }
}

static QString statusName(uint32_t st) {
    switch (st) {
    case 0x00000000: return QStringLiteral("STATUS_SUCCESS");
    case 0x00000103: return QStringLiteral("STATUS_PENDING");
    case 0x80000005: return QStringLiteral("STATUS_BUFFER_OVERFLOW");
    case 0x80000006: return QStringLiteral("STATUS_NO_MORE_FILES");
    case 0xC0000016: return QStringLiteral("STATUS_MORE_PROCESSING_REQUIRED");
    case 0xC0000022: return QStringLiteral("STATUS_ACCESS_DENIED");
    case 0xC0000034: return QStringLiteral("STATUS_OBJECT_NAME_NOT_FOUND");
    case 0xC0000035: return QStringLiteral("STATUS_OBJECT_NAME_COLLISION");
    case 0xC000003A: return QStringLiteral("STATUS_OBJECT_PATH_NOT_FOUND");
    case 0xC0000043: return QStringLiteral("STATUS_SHARING_VIOLATION");
    case 0xC000006D: return QStringLiteral("STATUS_LOGON_FAILURE");
    case 0xC000006E: return QStringLiteral("STATUS_ACCOUNT_RESTRICTION");
    case 0xC0000072: return QStringLiteral("STATUS_ACCOUNT_DISABLED");
    case 0xC00000BB: return QStringLiteral("STATUS_NOT_SUPPORTED");
    case 0xC000000D: return QStringLiteral("STATUS_INVALID_PARAMETER");
    case 0xC0000008: return QStringLiteral("STATUS_INVALID_HANDLE");
    case 0xC0000002: return QStringLiteral("STATUS_NOT_IMPLEMENTED");
    case 0xC00000BA: return QStringLiteral("STATUS_FILE_IS_A_DIRECTORY");
    case 0xC0000128: return QStringLiteral("STATUS_FILE_CLOSED");
    case 0xC0000120: return QStringLiteral("STATUS_CANCELLED");
    default:         return QString("0x%1").arg(st, 8, 16, QChar('0'));
    }
}

static QString flagsDescription(uint32_t f) {
    QStringList parts;
    if (f & 0x00000001) parts << QStringLiteral("Response");
    if (f & 0x00000002) parts << QStringLiteral("Async");
    if (f & 0x00000004) parts << QStringLiteral("Related");
    if (f & 0x00000008) parts << QStringLiteral("Signed");
    if (f & 0x10000000) parts << QStringLiteral("Replay");
    if (parts.isEmpty()) return QStringLiteral("Request");
    return parts.join(QStringLiteral(", "));
}

size_t Smb2Parser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet) {
    size_t available = len - offset;
    if (available < 8) return 0;

    const uint8_t *p = data + offset;

    bool hasNetBios = (p[0] == 0x00);
    size_t smbStart = offset;

    if (hasNetBios) {
        if (available < 4) return 0;
        uint32_t nbLen = rd24be(p + 1);
        if (nbLen < 4 || nbLen + 4 > available) return 0;
        smbStart = offset + 4;
    }

    size_t smbAvail = len - smbStart;
    if (smbAvail < 4) return 0;

    const uint8_t *smb = data + smbStart;

    if (smb[0] == 0xFF && smb[1] == 'S' && smb[2] == 'M' && smb[3] == 'B') {
        auto layer = std::make_shared<Smb2Layer>();
        layer->isSMB1 = true;
        layer->m_headerOffset = offset;
        layer->m_headerLength = available;
        if (hasNetBios)
            layer->netbiosLength = rd24be(data + offset + 1);

        packet.protocol = QStringLiteral("SMB1");
        packet.protocolFlags |= Packet::kProtoSMB2;
        packet.layers.push_back(layer);
        return 0;
    }

    if (smb[0] != 0xFE || smb[1] != 'S' || smb[2] != 'M' || smb[3] != 'B')
        return 0;

    if (smbAvail < 64) return 0;

    auto layer = std::make_shared<Smb2Layer>();
    layer->m_headerOffset = offset;
    layer->m_headerLength = (hasNetBios ? 4 : 0) + 64;
    layer->isSMB1 = false;

    if (hasNetBios)
        layer->netbiosLength = rd24be(data + offset + 1);

    layer->headerLength  = rd16le(smb + 4);
    layer->creditCharge  = rd16le(smb + 6);
    layer->status        = rd32le(smb + 8);
    layer->command       = rd16le(smb + 12);
    layer->creditReqResp = rd16le(smb + 14);
    layer->flags         = rd32le(smb + 16);
    layer->nextCommand   = rd32le(smb + 20);
    layer->messageId     = rd64le(smb + 24);
    layer->processId     = rd32le(smb + 32);
    layer->treeId        = rd32le(smb + 36);
    layer->sessionId     = rd64le(smb + 40);

    packet.protocol = QStringLiteral("SMB2");
    packet.protocolFlags |= Packet::kProtoSMB2;
    packet.layers.push_back(layer);
    return 0;
}

QString Smb2Layer::name() const {
    return isSMB1 ? QStringLiteral("SMB1") : QStringLiteral("SMB2");
}

QString Smb2Layer::summary() const {
    if (isSMB1)
        return QStringLiteral("SMB1");

    bool isResponse = (flags & 0x00000001) != 0;
    QString dir = isResponse ? QStringLiteral("Response") : QStringLiteral("Request");

    if (status != 0 && isResponse)
        return QString("SMB2 %1 %2 - %3").arg(commandName(command), dir, statusName(status));

    return QString("SMB2 %1 %2").arg(commandName(command), dir);
}

QList<ProtocolField> Smb2Layer::fields() const {
    QList<ProtocolField> result;

    if (isSMB1) {
        result.append({"Version", QStringLiteral("SMB1"), m_headerOffset, 4, false, {}});
        return result;
    }

    size_t hdrBase = m_headerOffset + (netbiosLength > 0 ? 4 : 0);

    if (netbiosLength > 0)
        result.append({"NetBIOS Length", QString::number(netbiosLength),
                       m_headerOffset, 4, false, {}});

    result.append({"Header Length", QString::number(headerLength),
                   hdrBase + 4, 2, false, {}});
    result.append({"Credit Charge", QString::number(creditCharge),
                   hdrBase + 6, 2, false, {}});
    result.append({"Status", statusName(status),
                   hdrBase + 8, 4, false, {}});
    result.append({"Command", QString("%1 (%2)").arg(commandName(command)).arg(command),
                   hdrBase + 12, 2, false, {}});
    result.append({"Credits", QString::number(creditReqResp),
                   hdrBase + 14, 2, false, {}});
    result.append({"Flags", QString("0x%1 (%2)")
                       .arg(flags, 8, 16, QChar('0'))
                       .arg(flagsDescription(flags)),
                   hdrBase + 16, 4, false, {}});
    result.append({"Next Command", QString::number(nextCommand),
                   hdrBase + 20, 4, false, {}});
    result.append({"Message ID", QString::number(messageId),
                   hdrBase + 24, 8, false, {}});
    result.append({"Process ID", QString::number(processId),
                   hdrBase + 32, 4, false, {}});
    result.append({"Tree ID", QString("0x%1").arg(treeId, 8, 16, QChar('0')),
                   hdrBase + 36, 4, false, {}});
    result.append({"Session ID", QString("0x%1").arg(sessionId, 16, 16, QChar('0')),
                   hdrBase + 40, 8, false, {}});

    return result;
}

bool Smb2Layer::applyEdit(int, const QString &, uint8_t *, size_t) {
    return false;
}

