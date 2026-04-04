#pragma once

#include "model/Packet.h"
#include <QHash>
#include <functional>
#include <unordered_map>
#include <cstdint>
#include <cstddef>

using ParserFunc = std::function<size_t(const uint8_t *data, size_t len,
                                        size_t offset, Packet &packet)>;

class ParserChain {
public:
    ParserChain();
    void parse(Packet &packet) const;
    void clearStreamCache();

    struct StreamCacheKey {
        QString ip1, ip2;
        uint16_t port1 = 0, port2 = 0;
        bool operator==(const StreamCacheKey &o) const {
            return ip1 == o.ip1 && ip2 == o.ip2 &&
                   port1 == o.port1 && port2 == o.port2;
        }
    };

private:
    ParserFunc m_ipv4Parser;
    ParserFunc m_ipv6Parser;
    std::unordered_map<uint8_t, ParserFunc> m_transportParsers;
    std::unordered_map<uint16_t, ParserFunc> m_appParsers;
    std::vector<ParserFunc> m_appFallbackParsers;
    std::unordered_map<uint16_t, QString> m_portProtocolNames;

    struct StreamProto {
        uint16_t flags = 0;
        QString name;
    };

    mutable QHash<StreamCacheKey, StreamProto> m_streamCache;
    static constexpr int kMaxStreamCacheSize = 50000;
    static constexpr uint16_t kCacheableFlags =
        Packet::kProtoSSH | Packet::kProtoHTTP | Packet::kProtoTLS |
        Packet::kProtoFTP | Packet::kProtoSMTP | Packet::kProtoWebSocket |
        Packet::kProtoSMB2;
};

inline size_t qHash(const ParserChain::StreamCacheKey &k, size_t seed = 0) {
    size_t h = qHash(k.ip1, seed);
    h ^= qHash(k.ip2, seed) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= qHash(k.port1, seed) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= qHash(k.port2, seed) + 0x9e3779b9 + (h << 6) + (h >> 2);
    return h;
}
