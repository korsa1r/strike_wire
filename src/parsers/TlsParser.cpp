#include "TlsParser.h"
#include "tls/SniExtractor.h"
#include <memory>

TlsLayer::TlsLayer(size_t offset, size_t length,
                     uint8_t contentType, uint16_t version,
                     uint16_t recordLen, const QString &sni)
    : m_contentType(contentType)
    , m_version(version)
    , m_recordLen(recordLen)
    , m_sni(sni)
{
    m_headerOffset = offset;
    m_headerLength = length;
}

static const char *tlsContentTypeName(uint8_t ct) {
    static const char *names[] = {"ChangeCipherSpec", "Alert", "Handshake", "ApplicationData"};
    if (ct >= 20 && ct <= 23) return names[ct - 20];
    return nullptr;
}

QString TlsLayer::summary() const {
    const char *tn = tlsContentTypeName(m_contentType);
    QString typeName = tn ? QString::fromLatin1(tn) : QString("Type %1").arg(m_contentType);

    QString s = QString("TLS %1").arg(typeName);
    if (!m_sni.isEmpty())
        s += QString(" [%1]").arg(m_sni);
    return s;
}

QList<ProtocolField> TlsLayer::fields() const {
    QList<ProtocolField> f;

    const char *tn = tlsContentTypeName(m_contentType);
    QString ctStr = tn ? QString::fromLatin1(tn) : QString::number(m_contentType);

    f.append({"Content Type", ctStr, m_headerOffset, 1, false, {}});

    QString verStr;
    uint16_t displayVersion = m_negotiatedVersion != 0 ? m_negotiatedVersion : m_version;
    switch (displayVersion) {
        case 0x0300: verStr = "SSL 3.0"; break;
        case 0x0301: verStr = "TLS 1.0"; break;
        case 0x0302: verStr = "TLS 1.1"; break;
        case 0x0303: verStr = "TLS 1.2"; break;
        case 0x0304: verStr = "TLS 1.3"; break;
        default: verStr = QString("0x%1").arg(displayVersion, 4, 16, QChar('0'));
    }
    f.append({"Version", verStr, m_headerOffset + 1, 2, false, {}});

    f.append({"Length", QString::number(m_recordLen), m_headerOffset + 3, 2, false, {}});

    if (!m_sni.isEmpty())
        f.append({"SNI", m_sni, 0, 0, false, {}});

    return f;
}

static inline uint16_t read16(const uint8_t *p) {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

size_t TlsParser::parse(const uint8_t *data, size_t len,
                         size_t offset, Packet &packet) {
    if (offset + 5 > len) return 0;

    uint8_t contentType = data[offset];
    if (contentType < 0x14 || contentType > 0x17) return 0;

    uint16_t version = read16(data + offset + 1);
    if (version < 0x0300 || version > 0x0304) return 0;

    uint16_t recordLen = read16(data + offset + 3);
    if (recordLen > 18432) return 0;

    QString sni;
    if (contentType == 0x16) {
        sni = SniExtractor::extractSni(
            reinterpret_cast<const char *>(data + offset),
            static_cast<int>(len - offset));
    }

    size_t totalLen = 5 + recordLen;
    if (offset + totalLen > len)
        totalLen = len - offset;

    auto layer = std::make_shared<TlsLayer>(
        offset, totalLen, contentType, version, recordLen, sni);

    if (contentType == 0x16 && recordLen >= 6) {
        size_t hsStart = offset + 5;
        size_t hsEnd = offset + 5 + recordLen;
        if (hsEnd > len) hsEnd = len;

        if (hsStart < hsEnd) {
            uint8_t hsType = data[hsStart];
            layer->setHandshakeType(hsType);

            if (hsStart + 4 <= hsEnd) {
                uint32_t hsLen = (static_cast<uint32_t>(data[hsStart + 1]) << 16)
                               | (static_cast<uint32_t>(data[hsStart + 2]) << 8)
                               |  static_cast<uint32_t>(data[hsStart + 3]);
                size_t hsBody = hsStart + 4;
                size_t hsBodyEnd = hsBody + hsLen;
                if (hsBodyEnd > hsEnd) hsBodyEnd = hsEnd;

                if (hsType == 0x01 && hsBody + 34 <= hsBodyEnd) {
                    layer->setClientRandom(QByteArray(
                        reinterpret_cast<const char *>(data + hsBody + 2), 32));
                }

                if (hsType == 0x02 && hsBody + 34 <= hsBodyEnd) {
                    layer->setServerRandom(QByteArray(
                        reinterpret_cast<const char *>(data + hsBody + 2), 32));

                    size_t pos = hsBody + 34;
                    if (pos < hsBodyEnd) {
                        uint8_t sidLen = data[pos];
                        pos += 1;
                        if (pos + sidLen <= hsBodyEnd) {
                            if (sidLen > 0)
                                layer->setSessionId(QByteArray(
                                    reinterpret_cast<const char *>(data + pos), sidLen));
                            pos += sidLen;
                            if (pos + 2 <= hsBodyEnd) {
                                layer->setCipherSuite(read16(data + pos));
                                pos += 2;

                                if (pos + 1 <= hsBodyEnd) {
                                    pos += 1;

                                    if (pos + 2 <= hsBodyEnd) {
                                        uint16_t extsTotalLen = read16(data + pos);
                                        pos += 2;
                                        size_t extsEnd = pos + extsTotalLen;
                                        if (extsEnd > hsBodyEnd) extsEnd = hsBodyEnd;

                                        while (pos + 4 <= extsEnd) {
                                            uint16_t extType = read16(data + pos);
                                            uint16_t extLen = read16(data + pos + 2);
                                            pos += 4;
                                            if (pos + extLen > extsEnd) break;

                                            if (extType == 0x002B && extLen >= 2)
                                                layer->setNegotiatedVersion(read16(data + pos));

                                            pos += extLen;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    packet.layers.push_back(std::move(layer));
    packet.protocolFlags |= Packet::kProtoTLS;

    return 0;
}
