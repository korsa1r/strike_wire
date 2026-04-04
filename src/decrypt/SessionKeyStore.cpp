#include "SessionKeyStore.h"
#include "Decryptors/IDecryptor.h"
#include <QHostAddress>

bool SessionKeyStore::hasSession(const ConnectionId &connId) {
    QReadLocker lock(&m_lock);
    return m_sessions.find(connId) != m_sessions.end();
}

SessionKeys SessionKeyStore::getSession(const ConnectionId &connId) {
    QWriteLocker lock(&m_lock);
    auto it = m_sessions.find(connId);
    if (it == m_sessions.end()) return {};
    it->second.lastUsed = std::chrono::steady_clock::now();
    return it->second;
}

void SessionKeyStore::storeSession(const ConnectionId &connId, const SessionKeys &session) {
    QWriteLocker lock(&m_lock);
    if (static_cast<int>(m_sessions.size()) >= kMaxSessions) {
        auto oldest = m_sessions.begin();
        for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
            if (it->second.lastUsed < oldest->second.lastUsed)
                oldest = it;
        }
        secureWipe(oldest->second.keys.clientWriteKey);
        secureWipe(oldest->second.keys.serverWriteKey);
        secureWipe(oldest->second.keys.clientWriteIV);
        secureWipe(oldest->second.keys.serverWriteIV);
        secureWipe(oldest->second.keys.clientMacKey);
        secureWipe(oldest->second.keys.serverMacKey);
        m_sessions.erase(oldest);
    }
    auto &stored = m_sessions[connId];
    stored = session;
    stored.lastUsed = std::chrono::steady_clock::now();
}

uint64_t SessionKeyStore::incrementSeqNum(const ConnectionId &connId, bool isClient) {
    QWriteLocker lock(&m_lock);
    auto it = m_sessions.find(connId);
    if (it == m_sessions.end()) return 0;
    it->second.lastUsed = std::chrono::steady_clock::now();
    uint64_t &seq = isClient ? it->second.clientSeqNum : it->second.serverSeqNum;
    if (seq >= UINT64_MAX - 1) return UINT64_MAX;
    uint64_t current = seq;
    ++seq;
    return current;
}

void SessionKeyStore::removeSession(const ConnectionId &connId) {
    QWriteLocker lock(&m_lock);
    m_sessions.erase(connId);
}

int SessionKeyStore::size() {
    QReadLocker lock(&m_lock);
    return static_cast<int>(m_sessions.size());
}

ConnectionId SessionKeyStore::makeConnId(const QString &srcIp, uint16_t srcPort,
                                          const QString &dstIp, uint16_t dstPort, uint8_t proto) {
    ConnectionId id;
    QHostAddress src(srcIp);
    QHostAddress dst(dstIp);
    id.srcIp = src.toIPv6Address();
    id.dstIp = dst.toIPv6Address();
    id.srcPort = srcPort;
    id.dstPort = dstPort;
    id.proto = proto;
    return id;
}
