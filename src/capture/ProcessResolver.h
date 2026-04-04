#pragma once

#include <QString>
#include <QHash>
#include <QMutex>
#include <QReadWriteLock>
#include <QElapsedTimer>
#include <atomic>
#include <thread>
#include <list>
#include <cstdint>
#include "utils/Limits.h"

typedef void *HANDLE;

class EtwProcessTracker;

struct ProcessInfo {
    uint32_t pid = 0;
    QString  name;
};

class ProcessResolver {
public:
    ~ProcessResolver();

    ProcessInfo resolve(uint16_t localPort, uint8_t proto);
    ProcessInfo resolveThreadSafe(uint16_t localPort, uint8_t proto);
    ProcessInfo resolveFullTuple(const QString &srcIp, uint16_t srcPort,
                                const QString &dstIp, uint16_t dstPort,
                                uint8_t proto);

    void setEtwTracker(EtwProcessTracker *tracker) { m_etwTracker = tracker; }

    void startFlowCapture();
    void stopFlowCapture();

private:
    void refreshTables();
    QString getProcessName(uint32_t pid);
    void flowLoop();

    QHash<uint16_t, uint32_t> m_tcpPortToPid;
    QHash<uint16_t, uint32_t> m_udpPortToPid;
    mutable QReadWriteLock m_tableLock;

    mutable QMutex            m_nameCacheMutex;
    QHash<uint32_t, QString>  m_pidNameCache;
    std::list<uint32_t>       m_nameCacheOrder;
    QHash<uint32_t, std::list<uint32_t>::iterator> m_nameCacheIterators;
    static constexpr int      kMaxNameCacheSize = Limits::Capture::kMaxProcessNameCache;

    mutable QMutex m_timerMutex;
    QElapsedTimer m_refreshTimer;
    bool          m_timerStarted = false;
    static constexpr qint64 kRefreshIntervalMs = Limits::Capture::kProcessRefreshMs;

    EtwProcessTracker *m_etwTracker = nullptr;

    HANDLE            m_flowHandle = reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1));
    std::atomic<bool> m_flowRunning{false};
    std::thread       m_flowThread;
    mutable QMutex    m_flowMutex;
    QHash<uint32_t, uint32_t> m_flowPidCache;
    QHash<uint32_t, uint32_t> m_flowPidCachePrev;
    static constexpr int kMaxFlowCacheSize = 100000;
};
