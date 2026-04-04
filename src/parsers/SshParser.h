#pragma once

#include "model/Packet.h"
#include <cstdint>
#include <cstddef>
#include <QStringList>

class SshLayer : public ProtocolLayer {
public:
    enum class PacketType { Banner, BinaryUnencrypted, Encrypted };

    PacketType packetType = PacketType::Banner;

    QString protoVersion;
    QString softwareVersion;
    QString comments;

    uint32_t packetLength = 0;
    uint8_t  paddingLength = 0;
    uint8_t  messageType = 0;

    QStringList kexAlgorithms;
    QStringList serverHostKeyAlgorithms;
    QStringList encClientToServer;
    QStringList encServerToClient;
    QStringList macClientToServer;
    QStringList macServerToClient;
    QStringList compClientToServer;
    QStringList compServerToClient;

    uint32_t disconnectReasonCode = 0;
    QString  disconnectDescription;

    QString name() const override { return QStringLiteral("SSH"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override;
};

namespace SshParser {
    size_t parse(const uint8_t *data, size_t len, size_t offset, Packet &packet);
}
