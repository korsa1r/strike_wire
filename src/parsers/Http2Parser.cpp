#include "Http2Parser.h"
#include "HpackDecoder.h"
#include <cstring>

static const char kH2Preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
static constexpr size_t kH2PrefaceLen = 24;
static constexpr size_t kFrameHeaderLen = 9;

QString Http2Layer::frameTypeName(uint8_t type)
{
    switch (type) {
    case 0: return "DATA";
    case 1: return "HEADERS";
    case 2: return "PRIORITY";
    case 3: return "RST_STREAM";
    case 4: return "SETTINGS";
    case 5: return "PUSH_PROMISE";
    case 6: return "PING";
    case 7: return "GOAWAY";
    case 8: return "WINDOW_UPDATE";
    case 9: return "CONTINUATION";
    default: return QString("UNKNOWN(%1)").arg(type);
    }
}

QStringList Http2Layer::decodedFlags(uint8_t type, uint8_t flags)
{
    QStringList result;
    if (flags & 0x01) {
        if (type == 0 || type == 1)
            result << "END_STREAM";
        else if (type == 4)
            result << "ACK";
        else if (type == 6)
            result << "ACK";
    }
    if ((flags & 0x04) && (type == 1 || type == 9))
        result << "END_HEADERS";
    if ((flags & 0x08) && (type == 0 || type == 1))
        result << "PADDED";
    if ((flags & 0x20) && type == 1)
        result << "PRIORITY";
    return result;
}

QString Http2Layer::summary() const
{
    if (!headers.isEmpty()) {
        if (!pseudoMethod.isEmpty() && !pseudoPath.isEmpty())
            return QString("HTTP/2 %1 %2 stream=%3").arg(pseudoMethod, pseudoPath).arg(streamId);
        if (!pseudoStatus.isEmpty())
            return QString("HTTP/2 %1 stream=%2").arg(pseudoStatus).arg(streamId);
    }

    QString s = "HTTP/2 " + frameTypeName(frameType);
    QStringList fl = decodedFlags(frameType, frameFlags);
    if (!fl.isEmpty())
        s += " [" + fl.join(", ") + "]";
    s += QString(" stream=%1, %2 bytes").arg(streamId).arg(payloadLength);
    return s;
}

QList<ProtocolField> Http2Layer::fields() const
{
    QList<ProtocolField> result;

    if (!headers.isEmpty()) {
        if (!pseudoMethod.isEmpty() && !pseudoPath.isEmpty()) {
            result.append({"Request", QString("%1 %2").arg(pseudoMethod, pseudoPath),
                           0, 0, false, {}});
        } else if (!pseudoStatus.isEmpty()) {
            result.append({"Response", QString("HTTP/2 %1").arg(pseudoStatus),
                           0, 0, false, {}});
        }

        for (const auto &hdr : headers) {
            if (hdr.first.startsWith(':')) continue;
            result.append({hdr.first, hdr.second, 0, 0, false, {}});
        }

        result.append({"Stream ID", QString::number(streamId), 0, 0, false, {}});
        return result;
    }

    result.append({"Frame Type", frameTypeName(frameType), 0, 0, false, {}});
    result.append({"Stream ID", QString::number(streamId), 0, 0, false, {}});
    result.append({"Payload Length", QString::number(payloadLength), 0, 0, false, {}});

    QStringList fl = decodedFlags(frameType, frameFlags);
    QString flagStr = fl.isEmpty() ? "none" : fl.join(", ");
    result.append({"Flags", QString("0x%1 (%2)").arg(frameFlags, 2, 16, QChar('0')).arg(flagStr),
                   0, 0, false, {}});

    if (frameType == 4 && payloadLength > 0) {
        result.append({"Settings", QString("%1 entries").arg(payloadLength / 6), 0, 0, false, {}});
    }
    if (frameType == 7) {
        result.append({"Type", "GOAWAY", 0, 0, false, {}});
    }

    return result;
}

bool Http2Parser::looksLikeHttp2(const uint8_t *data, size_t len)
{
    if (len >= kH2PrefaceLen && memcmp(data, kH2Preface, kH2PrefaceLen) == 0)
        return true;

    if (len < kFrameHeaderLen)
        return false;

    uint32_t frameLen = (static_cast<uint32_t>(data[0]) << 16)
                      | (static_cast<uint32_t>(data[1]) << 8)
                      |  static_cast<uint32_t>(data[2]);
    uint8_t type = data[3];
    uint32_t streamId = ((static_cast<uint32_t>(data[5]) & 0x7F) << 24)
                       | (static_cast<uint32_t>(data[6]) << 16)
                       | (static_cast<uint32_t>(data[7]) << 8)
                       |  static_cast<uint32_t>(data[8]);

    if (type > 9)
        return false;
    if (frameLen > 16384)
        return false;
    if (kFrameHeaderLen + frameLen > len)
        return false;

    if (type == 4 && frameLen % 6 != 0)
        return false;
    if (type == 6 && frameLen != 8)
        return false;
    if (type == 8 && frameLen != 4)
        return false;
    if (type == 3 && frameLen != 4)
        return false;

    if (type == 4 || type == 6) {
        if (streamId != 0) return false;
    } else {
        if (streamId == 0) return false;
    }

    size_t pos = kFrameHeaderLen + frameLen;
    if (pos < len && pos + kFrameHeaderLen <= len) {
        uint8_t nextType = data[pos + 3];
        if (nextType > 9) return false;
    }

    return true;
}

size_t Http2Parser::parse(const uint8_t *data, size_t len, size_t offset, Packet &packet,
                           HpackDecoder *decoder)
{
    const uint8_t *p = data + offset;
    size_t remaining = len - offset;

    if (remaining >= kH2PrefaceLen && memcmp(p, kH2Preface, kH2PrefaceLen) == 0) {
        p += kH2PrefaceLen;
        remaining -= kH2PrefaceLen;
    }

    bool parsedAny = false;
    bool awaitingCont = false;
    uint32_t expectContStreamId = 0;

    while (remaining >= kFrameHeaderLen) {
        uint32_t frameLen = (static_cast<uint32_t>(p[0]) << 16)
                          | (static_cast<uint32_t>(p[1]) << 8)
                          |  static_cast<uint32_t>(p[2]);
        uint8_t type = p[3];
        uint8_t flags = p[4];
        uint32_t streamId = ((static_cast<uint32_t>(p[5]) & 0x7F) << 24)
                           | (static_cast<uint32_t>(p[6]) << 16)
                           | (static_cast<uint32_t>(p[7]) << 8)
                           |  static_cast<uint32_t>(p[8]);

        if (type > 9)
            break;

        if (awaitingCont && type != 9) {
            if (decoder)
                decoder->decodeHeaderBlock(nullptr, 0, true);
            awaitingCont = false;
        }

        if (awaitingCont && type == 9 && streamId != expectContStreamId) {
            if (decoder)
                decoder->decodeHeaderBlock(nullptr, 0, true);
            awaitingCont = false;
        }

        auto layer = std::make_shared<Http2Layer>();
        layer->frameType = type;
        layer->frameFlags = flags;
        layer->streamId = streamId;
        layer->payloadLength = frameLen;
        layer->m_headerOffset = static_cast<size_t>(p - data);

        if (frameLen > SIZE_MAX - kFrameHeaderLen) break;
        size_t totalFrameSize = kFrameHeaderLen + frameLen;
        layer->m_headerLength = totalFrameSize;
        if (totalFrameSize > remaining)
            break;

        const uint8_t *payload = p + kFrameHeaderLen;
        size_t payloadAvail = frameLen;

        if (decoder && payloadAvail > 0) {
            if (type == 1 || type == 9) {
                size_t headerBlockOff = 0;
                size_t usable = payloadAvail;

                if (type == 1) {
                    if (flags & 0x08) {
                        uint8_t padLen = payload[0];
                        headerBlockOff = 1;
                        if (usable >= 1 + static_cast<size_t>(padLen))
                            usable = usable - 1 - padLen;
                        else
                            usable = 0;
                    }
                    if (flags & 0x20) {
                        headerBlockOff += 5;
                        if (usable > 5)
                            usable -= 5;
                        else
                            usable = 0;
                    }
                }

                bool endHeaders = (flags & 0x04) != 0;
                if (usable > 0) {
                    layer->headers = decoder->decodeHeaderBlock(
                        payload + headerBlockOff, usable, endHeaders);
                }

                if (!endHeaders) {
                    awaitingCont = true;
                    expectContStreamId = streamId;
                } else {
                    awaitingCont = false;
                }

                for (const auto &h : layer->headers) {
                    if (h.first == ":method") layer->pseudoMethod = h.second;
                    else if (h.first == ":path") layer->pseudoPath = h.second;
                    else if (h.first == ":status") layer->pseudoStatus = h.second;
                    else if (h.first == ":authority") layer->pseudoAuthority = h.second;
                }
            }

            if (type == 4 && (flags & 0x01) == 0) {
                for (size_t i = 0; i + 5 < payloadAvail; i += 6) {
                    uint16_t id = (static_cast<uint16_t>(payload[i]) << 8) | payload[i + 1];
                    uint32_t val = (static_cast<uint32_t>(payload[i + 2]) << 24)
                                 | (static_cast<uint32_t>(payload[i + 3]) << 16)
                                 | (static_cast<uint32_t>(payload[i + 4]) << 8)
                                 |  payload[i + 5];
                    if (id == 1)
                        decoder->updateDynamicTableSize(val);
                }
            }
        }

        packet.layers.push_back(layer);
        parsedAny = true;

        p += totalFrameSize;
        remaining -= totalFrameSize;
    }

    if (parsedAny) {
        packet.protocol = QStringLiteral("HTTP");
        packet.protocolFlags |= Packet::kProtoHTTP;
    }

    return 0;
}
