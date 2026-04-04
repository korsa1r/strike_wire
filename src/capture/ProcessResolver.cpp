#include "ProcessResolver.h"
#include "keyscan/EtwProcessTracker.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windivert.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <windows.h>

ProcessResolver::~ProcessResolver()
{
    stopFlowCapture();
}

ProcessInfo ProcessResolver::resolve(uint16_t localPort, uint8_t proto) {
    {
        uint32_t key = (static_cast<uint32_t>(proto) << 16) | localPort;
        QMutexLocker lock(&m_flowMutex);
        auto it = m_flowPidCache.find(key);
        if (it != m_flowPidCache.end()) {
            uint32_t pid = it.value();
            lock.unlock();
            return { pid, getProcessName(pid) };
        }
        auto prevIt = m_flowPidCachePrev.find(key);
        if (prevIt != m_flowPidCachePrev.end()) {
            uint32_t pid = prevIt.value();
            m_flowPidCache[key] = pid;
            lock.unlock();
            return { pid, getProcessName(pid) };
        }
    }

    if (m_etwTracker) {
        uint32_t etwPid = m_etwTracker->pidForLocalPort(localPort, proto);
        if (etwPid != 0)
            return { etwPid, getProcessName(etwPid) };
    }

    {
        QMutexLocker timerLock(&m_timerMutex);
        if (!m_timerStarted || m_refreshTimer.elapsed() >= kRefreshIntervalMs) {
            refreshTables();
            m_refreshTimer.restart();
            m_timerStarted = true;
        }
    }

    uint32_t pid = 0;
    {
        QReadLocker readLock(&m_tableLock);
        if (proto == 6) {
            auto it = m_tcpPortToPid.find(localPort);
            if (it != m_tcpPortToPid.end()) pid = it.value();
        } else if (proto == 17) {
            auto it = m_udpPortToPid.find(localPort);
            if (it != m_udpPortToPid.end()) pid = it.value();
        }
    }

    if (pid == 0) return {};
    return { pid, getProcessName(pid) };
}

ProcessInfo ProcessResolver::resolveFullTuple(const QString &srcIp, uint16_t srcPort,
                                               const QString &dstIp, uint16_t dstPort,
                                               uint8_t proto) {
    if (m_etwTracker) {
        uint32_t etwPid = m_etwTracker->pidForConnection(srcIp, srcPort, dstIp, dstPort, proto);
        if (etwPid != 0)
            return { etwPid, getProcessName(etwPid) };
    }

    uint16_t localPort = srcPort;
    return resolve(localPort, proto);
}

void ProcessResolver::refreshTables() {
    QWriteLocker writeLock(&m_tableLock);
    m_tcpPortToPid.clear();
    m_udpPortToPid.clear();

    {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6,
                            TCP_TABLE_OWNER_PID_ALL, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6,
                                    TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                auto *table = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    auto &row = table->table[i];
                    m_tcpPortToPid[ntohs(static_cast<uint16_t>(row.dwLocalPort))] =
                        row.dwOwningPid;
                }
            }
        }
    }

    {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET,
                                    TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                auto *table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    auto &row = table->table[i];
                    m_tcpPortToPid[ntohs(static_cast<uint16_t>(row.dwLocalPort))] =
                        row.dwOwningPid;
                }
            }
        }
    }

    {
        ULONG size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET6,
                            UDP_TABLE_OWNER_PID, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET6,
                                    UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                auto *table = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    auto &row = table->table[i];
                    m_udpPortToPid[ntohs(static_cast<uint16_t>(row.dwLocalPort))] =
                        row.dwOwningPid;
                }
            }
        }
    }

    {
        ULONG size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET,
                            UDP_TABLE_OWNER_PID, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET,
                                    UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                auto *table = reinterpret_cast<MIB_UDPTABLE_OWNER_PID *>(buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    auto &row = table->table[i];
                    m_udpPortToPid[ntohs(static_cast<uint16_t>(row.dwLocalPort))] =
                        row.dwOwningPid;
                }
            }
        }
    }
}

QString ProcessResolver::getProcessName(uint32_t pid) {
    {
        QMutexLocker lock(&m_nameCacheMutex);
        auto it = m_pidNameCache.find(pid);
        if (it != m_pidNameCache.end()) {
            auto lruIt = m_nameCacheIterators.find(pid);
            if (lruIt != m_nameCacheIterators.end()) {
                m_nameCacheOrder.erase(lruIt.value());
                m_nameCacheOrder.push_back(pid);
                lruIt.value() = std::prev(m_nameCacheOrder.end());
            }
            return it.value();
        }
    }

    QString name = QStringLiteral("Unknown");

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess) {
        WCHAR path[MAX_PATH];
        DWORD pathSize = MAX_PATH;
        if (QueryFullProcessImageNameW(hProcess, 0, path, &pathSize)) {
            QString fullPath = QString::fromWCharArray(path, pathSize);
            int lastSlash = fullPath.lastIndexOf('\\');
            name = (lastSlash >= 0) ? fullPath.mid(lastSlash + 1) : fullPath;
        }
        CloseHandle(hProcess);
    }

    QMutexLocker lock(&m_nameCacheMutex);
    m_pidNameCache.insert(pid, name);
    m_nameCacheOrder.push_back(pid);
    m_nameCacheIterators[pid] = std::prev(m_nameCacheOrder.end());
    while (m_pidNameCache.size() > kMaxNameCacheSize && !m_nameCacheOrder.empty()) {
        uint32_t oldest = m_nameCacheOrder.front();
        m_nameCacheOrder.pop_front();
        m_nameCacheIterators.remove(oldest);
        m_pidNameCache.remove(oldest);
    }
    return name;
}

void ProcessResolver::startFlowCapture()
{
    if (m_flowRunning.load()) return;

    m_flowHandle = WinDivertOpen("true", WINDIVERT_LAYER_FLOW, 0,
                                  WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (m_flowHandle == INVALID_HANDLE_VALUE)
        return;

    m_flowRunning.store(true);
    m_flowThread = std::thread(&ProcessResolver::flowLoop, this);
}

void ProcessResolver::stopFlowCapture()
{
    if (!m_flowRunning.exchange(false))
        return;

    if (m_flowHandle != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(m_flowHandle, WINDIVERT_SHUTDOWN_BOTH);
        WinDivertClose(m_flowHandle);
        m_flowHandle = INVALID_HANDLE_VALUE;
    }

    if (m_flowThread.joinable())
        m_flowThread.join();
}

ProcessInfo ProcessResolver::resolveThreadSafe(uint16_t localPort, uint8_t proto)
{
    {
        uint32_t key = (static_cast<uint32_t>(proto) << 16) | localPort;
        QMutexLocker lock(&m_flowMutex);
        auto it = m_flowPidCache.find(key);
        if (it != m_flowPidCache.end()) {
            uint32_t pid = it.value();
            lock.unlock();
            return { pid, getProcessName(pid) };
        }
        auto prevIt = m_flowPidCachePrev.find(key);
        if (prevIt != m_flowPidCachePrev.end()) {
            uint32_t pid = prevIt.value();
            m_flowPidCache[key] = pid;
            lock.unlock();
            return { pid, getProcessName(pid) };
        }
    }

    if (m_etwTracker) {
        uint32_t etwPid = m_etwTracker->pidForLocalPort(localPort, proto);
        if (etwPid != 0)
            return { etwPid, getProcessName(etwPid) };
    }

    return {};
}

void ProcessResolver::flowLoop()
{
    WINDIVERT_ADDRESS addr;
    char dummy[1];

    while (m_flowRunning.load()) {
        UINT recvLen = 0;
        if (!WinDivertRecv(m_flowHandle, dummy, sizeof(dummy), &recvLen, &addr)) {
            if (!m_flowRunning.load()) break;
            continue;
        }

        if (addr.Event != WINDIVERT_EVENT_FLOW_ESTABLISHED)
            continue;

        uint32_t pid = addr.Flow.ProcessId;
        if (pid == 0) continue;

        uint16_t localPort = addr.Flow.LocalPort;
        uint8_t proto = addr.Flow.Protocol;
        uint32_t key = (static_cast<uint32_t>(proto) << 16) | localPort;

        {
            QMutexLocker lock(&m_flowMutex);
            if (m_flowPidCache.size() >= kMaxFlowCacheSize) {
                m_flowPidCachePrev = std::move(m_flowPidCache);
                m_flowPidCache.clear();
                m_flowPidCache.reserve(kMaxFlowCacheSize / 2);
            }
            m_flowPidCache[key] = pid;
        }

        getProcessName(pid);
    }
}
