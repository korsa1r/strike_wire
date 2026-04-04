#pragma once

#include "model/Packet.h"
#include "model/ProtocolLayer.h"
#include <cstdint>
#include <cstddef>

class TlsLayer : public ProtocolLayer {
public:
    TlsLayer(size_t offset, size_t length,
             uint8_t contentType, uint16_t version, uint16_t recordLen,
             const QString &sni);

    QString name() const override { return QStringLiteral("TLS"); }
    QString summary() const override;
    QList<ProtocolField> fields() const override;
    bool applyEdit(int fieldIndex, const QString &newValue,
                   uint8_t *rawPacket, size_t packetLen) override {
        Q_UNUSED(fieldIndex); Q_UNUSED(newValue); Q_UNUSED(rawPacket); Q_UNUSED(packetLen);
        return false;
    }

    uint8_t contentType() const { return m_contentType; }
    uint16_t version() const { return m_version; }

    const QByteArray &clientRandom() const { return m_clientRandom; }
    void setClientRandom(const QByteArray &cr) { m_clientRandom = cr; }

    const QByteArray &serverRandom() const { return m_serverRandom; }
    void setServerRandom(const QByteArray &sr) { m_serverRandom = sr; }

    uint16_t cipherSuite() const { return m_cipherSuite; }
    void setCipherSuite(uint16_t cs) { m_cipherSuite = cs; }

    const QByteArray &sessionId() const { return m_sessionId; }
    void setSessionId(const QByteArray &sid) { m_sessionId = sid; }

    uint8_t handshakeType() const { return m_handshakeType; }
    void setHandshakeType(uint8_t ht) { m_handshakeType = ht; }

    uint16_t negotiatedVersion() const { return m_negotiatedVersion; }
    void setNegotiatedVersion(uint16_t v) { m_negotiatedVersion = v; }

private:
    uint8_t  m_contentType;
    uint16_t m_version;
    uint16_t m_recordLen;
    QString  m_sni;

    QByteArray m_clientRandom;
    QByteArray m_serverRandom;
    uint16_t   m_cipherSuite = 0;
    QByteArray m_sessionId;
    uint8_t    m_handshakeType = 0;
    uint16_t   m_negotiatedVersion = 0;
};

class TlsParser {
public:
    static size_t parse(const uint8_t *data, size_t len,
                        size_t offset, Packet &packet);
};
