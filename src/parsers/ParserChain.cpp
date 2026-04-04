#include "ParserChain.h"
#include "IPv4Parser.h"
#include "IPv6Parser.h"
#include "TcpParser.h"
#include "UdpParser.h"
#include "IcmpParser.h"
#include "HttpParser.h"
#include "DnsParser.h"
#include "DhcpParser.h"
#include "FtpParser.h"
#include "SmtpParser.h"
#include "WebSocketParser.h"
#include "TlsParser.h"
#include "Http2Parser.h"
#include "SshParser.h"
#include "Smb2Parser.h"

static ParserChain::StreamCacheKey makeStreamKey(const QString &srcIp, uint16_t srcPort,
                                                  const QString &dstIp, uint16_t dstPort) {
    if (srcIp < dstIp || (srcIp == dstIp && srcPort <= dstPort))
        return {srcIp, dstIp, srcPort, dstPort};
    return {dstIp, srcIp, dstPort, srcPort};
}

ParserChain::ParserChain() {
    m_ipv4Parser = IPv4Parser::parse;
    m_ipv6Parser = IPv6Parser::parse;

    m_transportParsers[6]  = TcpParser::parse;
    m_transportParsers[17] = UdpParser::parse;
    m_transportParsers[1]  = IcmpParser::parse;
    m_transportParsers[58] = IcmpParser::parseV6;

    m_appParsers[80]   = HttpParser::parse;
    m_appParsers[8080] = HttpParser::parse;
    m_appParsers[53]   = DnsParser::parse;
    m_appParsers[5353] = DnsParser::parse;
    m_appParsers[67]   = DhcpParser::parse;
    m_appParsers[68]   = DhcpParser::parse;
    m_appParsers[22]   = SshParser::parse;
    m_appParsers[21]   = FtpParser::parse;
    m_appParsers[25]   = SmtpParser::parse;
    m_appParsers[587]  = SmtpParser::parse;
    m_appParsers[465]  = SmtpParser::parse;
    m_appParsers[443]  = TlsParser::parse;
    m_appParsers[8443] = TlsParser::parse;
    m_appParsers[993]  = TlsParser::parse;
    m_appParsers[995]  = TlsParser::parse;
    m_appParsers[5355] = DnsParser::parse;
    m_appParsers[853]  = TlsParser::parse;
    m_appParsers[636]  = TlsParser::parse;
    m_appParsers[990]  = TlsParser::parse;
    m_appParsers[445]  = Smb2Parser::parse;
    m_appParsers[139]  = Smb2Parser::parse;

    m_appFallbackParsers.push_back(SshParser::parse);
    m_appFallbackParsers.push_back(TlsParser::parse);
    m_appFallbackParsers.push_back([](const uint8_t *data, size_t len, size_t offset, Packet &pkt) -> size_t {
        return Http2Parser::parse(data, len, offset, pkt);
    });
    m_appFallbackParsers.push_back(HttpParser::parse);
    m_appFallbackParsers.push_back(DnsParser::parse);
    m_appFallbackParsers.push_back(WebSocketParser::parse);

    m_portProtocolNames[22]   = "SSH";
    m_portProtocolNames[80]   = "HTTP";
    m_portProtocolNames[8080] = "HTTP";
    m_portProtocolNames[443]  = "TLS";
    m_portProtocolNames[8443] = "TLS";
    m_portProtocolNames[993]  = "TLS";
    m_portProtocolNames[995]  = "TLS";
    m_portProtocolNames[53]   = "DNS";
    m_portProtocolNames[5353] = "DNS";
    m_portProtocolNames[67]   = "DHCP";
    m_portProtocolNames[68]   = "DHCP";
    m_portProtocolNames[21]   = "FTP";
    m_portProtocolNames[25]   = "SMTP";
    m_portProtocolNames[587]  = "SMTP";
    m_portProtocolNames[465]  = "SMTP";
    m_portProtocolNames[5355] = "DNS";
    m_portProtocolNames[853]  = "TLS";
    m_portProtocolNames[636]  = "TLS";
    m_portProtocolNames[990]  = "TLS";
    m_portProtocolNames[445]  = "SMB2";
    m_portProtocolNames[139]  = "SMB2";
}

void ParserChain::clearStreamCache() {
    m_streamCache.clear();
}

void ParserChain::parse(Packet &packet) const {
    const auto *data = reinterpret_cast<const uint8_t *>(packet.rawData.constData());
    size_t len = static_cast<size_t>(packet.rawData.size());
    if (len == 0) return;

    uint8_t version = (data[0] >> 4) & 0x0F;
    uint8_t nextProto = 0;
    size_t transportOffset = 0;

    if (version == 4) {
        transportOffset = m_ipv4Parser(data, len, 0, packet);
        if (transportOffset > 0 && len >= 20)
            nextProto = data[9];
    } else if (version == 6) {
        transportOffset = m_ipv6Parser(data, len, 0, packet);
        if (transportOffset > 0 && !packet.layers.empty()) {
            if (auto *ipv6 = dynamic_cast<IPv6Layer *>(packet.layers.back().get()))
                nextProto = ipv6->finalNextHeader;
        }
    }

    if (transportOffset == 0) return;

    uint16_t srcPort = 0, dstPort = 0;
    size_t appOffset = 0;

    auto transportIt = m_transportParsers.find(nextProto);
    if (transportIt != m_transportParsers.end()) {
        appOffset = transportIt->second(data, len, transportOffset, packet);
        if ((nextProto == 6 || nextProto == 17) && len >= transportOffset + 4) {
            srcPort = (static_cast<uint16_t>(data[transportOffset]) << 8) | data[transportOffset + 1];
            dstPort = (static_cast<uint16_t>(data[transportOffset + 2]) << 8) | data[transportOffset + 3];
            packet.srcPort = srcPort;
            packet.dstPort = dstPort;
        }
    }

    if (srcPort == 443 || dstPort == 443 || srcPort == 8443 || dstPort == 8443
        || srcPort == 993 || dstPort == 993 || srcPort == 995 || dstPort == 995) {
        packet.protocolFlags |= Packet::kProtoTLS;
    }

    bool streamCached = false;
    StreamProto cachedProto;
    StreamCacheKey streamKey;
    bool hasStreamKey = false;

    if (nextProto == 6 && !packet.srcIp.isEmpty() && !packet.dstIp.isEmpty()
        && (srcPort != 0 || dstPort != 0)) {
        streamKey = makeStreamKey(packet.srcIp, srcPort, packet.dstIp, dstPort);
        hasStreamKey = true;

        auto cached = m_streamCache.constFind(streamKey);
        if (cached != m_streamCache.constEnd()) {
            streamCached = true;
            cachedProto = cached.value();
            packet.protocolFlags |= cachedProto.flags;
        }
    }

    size_t layersBefore = packet.layers.size();

    if (appOffset > 0 && appOffset < len) {
        auto appIt = m_appParsers.find(dstPort);
        if (appIt == m_appParsers.end())
            appIt = m_appParsers.find(srcPort);
        if (appIt != m_appParsers.end())
            appIt->second(data, len, appOffset, packet);

        if (packet.layers.size() == layersBefore) {
            for (const auto &fallback : m_appFallbackParsers) {
                fallback(data, len, appOffset, packet);
                if (packet.layers.size() > layersBefore)
                    break;
            }
        }
    }

    bool appLayerAdded = packet.layers.size() > layersBefore;

    if (!packet.layers.empty())
        packet.protocol = packet.layers.back()->name();

    if (packet.protocolFlags & Packet::kProtoHTTP)
        packet.protocol = "HTTP";

    if ((packet.protocol == "TCP" || packet.protocol == "UDP")
        && appOffset > 0 && appOffset < len) {
        if (streamCached && !appLayerAdded) {
            if (cachedProto.flags & Packet::kProtoSSH) {
                auto layer = std::make_shared<SshLayer>();
                layer->packetType = SshLayer::PacketType::Encrypted;
                layer->m_headerOffset = appOffset;
                layer->m_headerLength = len - appOffset;
                packet.layers.push_back(layer);
            }
            packet.protocol = cachedProto.name;
        } else if (!appLayerAdded) {
            auto it = m_portProtocolNames.find(dstPort);
            if (it == m_portProtocolNames.end())
                it = m_portProtocolNames.find(srcPort);
            if (it != m_portProtocolNames.end())
                packet.protocol = it->second;
        }
    }

    if (hasStreamKey && appLayerAdded) {
        uint16_t detectedFlags = packet.protocolFlags & kCacheableFlags;
        if (detectedFlags != 0) {
            if (!streamCached && m_streamCache.size() >= kMaxStreamCacheSize)
                m_streamCache.clear();
            m_streamCache[streamKey] = {detectedFlags, packet.protocol};
        }
    }
}
