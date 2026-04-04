#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <vector>
#include <memory>

#include <windivert.h>
#include "ProtocolLayer.h"

struct Packet {
    enum ProtocolFlag : uint16_t {
        kProtoNone   = 0,
        kProtoIPv4   = 1 << 0,
        kProtoIPv6   = 1 << 1,
        kProtoTCP    = 1 << 2,
        kProtoUDP    = 1 << 3,
        kProtoICMP   = 1 << 4,
        kProtoICMPv6 = 1 << 5,
        kProtoHTTP      = 1 << 6,
        kProtoDNS       = 1 << 7,
        kProtoDHCP      = 1 << 8,
        kProtoFTP       = 1 << 9,
        kProtoSMTP      = 1 << 10,
        kProtoWebSocket = 1 << 11,
        kProtoTLS       = 1 << 12,
        kProtoSSH       = 1 << 13,
        kProtoSMB2      = 1 << 14,
    };

    QByteArray        rawData;
    WINDIVERT_ADDRESS addr{};

    int               index = 0;
    QDateTime         timestamp;
    QString           srcIp;
    QString           dstIp;
    uint16_t          srcPort = 0;
    uint16_t          dstPort = 0;
    QString           protocol;
    bool              outbound = false;
    uint16_t          protocolFlags = kProtoNone;

    bool              isSynthetic = false;
    bool              isDecrypted = false;
    bool              isIntercepted = false;
    QString           tlsHostname;
    int               tlsConnectionId = -1;

    uint32_t          pid = 0;
    QString           processName;

    std::vector<std::shared_ptr<ProtocolLayer>> layers;

    int length() const { return static_cast<int>(rawData.size()); }
};

Q_DECLARE_METATYPE(std::shared_ptr<Packet>)
