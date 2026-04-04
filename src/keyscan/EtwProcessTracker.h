#pragma once

#include <QThread>
#include <QReadWriteLock>
#include <QString>
#include <unordered_map>
#include <atomic>
#include <chrono>
#include <cstdint>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

#include "decrypt/SessionKeyStore.h"
#include "utils/Limits.h"

class EtwProcessTracker : public QThread {
    Q_OBJECT
public:
    explicit EtwProcessTracker(QObject *parent = nullptr);
    ~EtwProcessTracker() override;

    void stopTracing();

    uint32_t pidForConnection(const QString &srcIp, uint16_t srcPort,
                              const QString &dstIp, uint16_t dstPort,
                              uint8_t proto) const;

    uint32_t pidForLocalPort(uint16_t localPort, uint8_t proto) const;

    int entryCount() const;

protected:
    void run() override;

private:
    static void WINAPI eventCallback(PEVENT_RECORD event);
    void processEvent(PEVENT_RECORD event);
    void insertEntry(uint32_t pid, uint32_t srcIp, uint16_t srcPort,
                     uint32_t dstIp, uint16_t dstPort, uint8_t proto);
    void cleanup();

    std::atomic<bool> m_running{false};
    TRACEHANDLE m_sessionHandle = 0;
    TRACEHANDLE m_traceHandle = INVALID_PROCESSTRACE_HANDLE;

    struct ConnEntry {
        uint32_t pid = 0;
        std::chrono::steady_clock::time_point timestamp;
    };

    mutable QReadWriteLock m_mapLock;
    std::unordered_map<ConnectionId, ConnEntry, ConnectionIdHash> m_connMap;
    std::unordered_map<uint32_t, ConnEntry> m_portMap;

    static std::atomic<EtwProcessTracker *> s_instance;

    static constexpr int kMaxEntries = Limits::Log::kMaxEtwEntries;
    static constexpr int kExpirySeconds = Limits::Log::kEtwExpirySeconds;

    static const GUID kKernelNetworkGuid;
};
