#pragma once

#include <QByteArray>
#include <QHostAddress>
#include <QReadWriteLock>
#include <unordered_map>
#include <chrono>
#include <cstdint>
#include <cstring>
#include "KeyDerivation.h"
#include "Decryptors/IDecryptor.h"
#include "utils/Limits.h"

struct ConnectionId {
    Q_IPV6ADDR srcIp = {};
    Q_IPV6ADDR dstIp = {};
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    uint8_t  proto = 0;

    bool operator==(const ConnectionId &o) const {
        return std::memcmp(&srcIp, &o.srcIp, 16) == 0 &&
               std::memcmp(&dstIp, &o.dstIp, 16) == 0 &&
               srcPort == o.srcPort && dstPort == o.dstPort && proto == o.proto;
    }

    static Q_IPV6ADDR fromIPv4(uint32_t ipv4) {
        Q_IPV6ADDR addr = {};
        addr[10] = 0xFF;
        addr[11] = 0xFF;
        addr[12] = static_cast<quint8>((ipv4 >> 24) & 0xFF);
        addr[13] = static_cast<quint8>((ipv4 >> 16) & 0xFF);
        addr[14] = static_cast<quint8>((ipv4 >> 8) & 0xFF);
        addr[15] = static_cast<quint8>(ipv4 & 0xFF);
        return addr;
    }
};

struct ConnectionIdHash {
    size_t operator()(const ConnectionId &c) const {
        size_t h = 0;
        for (int i = 0; i < 16; ++i)
            h = h * 131 + c.srcIp[i];
        for (int i = 0; i < 16; ++i)
            h = h * 131 + c.dstIp[i];
        h ^= std::hash<uint16_t>()(c.srcPort) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>()(c.dstPort) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint8_t>()(c.proto) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

struct SessionKeys {
    DerivedKeys keys;
    uint16_t cipherSuite = 0;
    uint16_t tlsVersion = 0;
    uint64_t clientSeqNum = 0;
    uint64_t serverSeqNum = 0;
    std::chrono::steady_clock::time_point lastUsed;
};

class SessionKeyStore {
public:
    SessionKeyStore() = default;

    bool hasSession(const ConnectionId &connId);
    SessionKeys getSession(const ConnectionId &connId);
    void storeSession(const ConnectionId &connId, const SessionKeys &session);
    uint64_t incrementSeqNum(const ConnectionId &connId, bool isClient);
    void removeSession(const ConnectionId &connId);
    int size();

    static ConnectionId makeConnId(const QString &srcIp, uint16_t srcPort,
                                    const QString &dstIp, uint16_t dstPort, uint8_t proto);

private:
    mutable QReadWriteLock m_lock;
    std::unordered_map<ConnectionId, SessionKeys, ConnectionIdHash> m_sessions;
    static constexpr int kMaxSessions = Limits::Tls::kMaxSessions;
};
