#include "EtwProcessTracker.h"
#include "log/Logger.h"

#include <winsock2.h>
#include <QHostAddress>

#pragma comment(lib, "advapi32.lib")

const GUID EtwProcessTracker::kKernelNetworkGuid =
    {0x7DD42A49, 0x5329, 0x4832, {0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}};

std::atomic<EtwProcessTracker *> EtwProcessTracker::s_instance{nullptr};

EtwProcessTracker::EtwProcessTracker(QObject *parent) : QThread(parent) {
    s_instance.store(this);
}

EtwProcessTracker::~EtwProcessTracker() {
    s_instance.store(nullptr);
    stopTracing();
    wait(Limits::kThreadShutdownMs);
}

void EtwProcessTracker::stopTracing() {
    m_running.store(false);
    if (m_sessionHandle != 0) {
        EVENT_TRACE_PROPERTIES *props = static_cast<EVENT_TRACE_PROPERTIES *>(
            calloc(1, sizeof(EVENT_TRACE_PROPERTIES) + 1024));
        props->Wnode.BufferSize = sizeof(EVENT_TRACE_PROPERTIES) + 1024;
        ControlTraceW(m_sessionHandle, nullptr, props, EVENT_TRACE_CONTROL_STOP);
        free(props);
        m_sessionHandle = 0;
    }
    if (m_traceHandle != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(m_traceHandle);
        m_traceHandle = INVALID_PROCESSTRACE_HANDLE;
    }
}

void WINAPI EtwProcessTracker::eventCallback(PEVENT_RECORD event) {
    auto *inst = s_instance.load();
    if (inst && inst->m_running.load())
        inst->processEvent(event);
}

struct TcpIpV4Event {
    uint32_t pid;
    uint32_t size;
    uint32_t daddr;
    uint32_t saddr;
    uint16_t dport;
    uint16_t sport;
};

struct UdpIpV4Event {
    uint32_t pid;
    uint32_t size;
    uint32_t daddr;
    uint32_t saddr;
    uint16_t dport;
    uint16_t sport;
};

void EtwProcessTracker::processEvent(PEVENT_RECORD event) {
    if (!event || !event->UserData) return;

    uint16_t eventId = event->EventHeader.EventDescriptor.Id;
    uint32_t pid = event->EventHeader.ProcessId;

    bool isTcp = (eventId >= 10 && eventId <= 15);
    bool isUdp = (eventId >= 26 && eventId <= 31);
    if (!isTcp && !isUdp) return;

    uint8_t proto = isTcp ? 6 : 17;

    if (isTcp && event->UserDataLength >= sizeof(TcpIpV4Event)) {
        auto *data = static_cast<const TcpIpV4Event *>(event->UserData);
        uint32_t eventPid = data->pid ? data->pid : pid;
        insertEntry(eventPid, ntohl(data->saddr), ntohs(data->sport),
                    ntohl(data->daddr), ntohs(data->dport), proto);
    } else if (isUdp && event->UserDataLength >= sizeof(UdpIpV4Event)) {
        auto *data = static_cast<const UdpIpV4Event *>(event->UserData);
        uint32_t eventPid = data->pid ? data->pid : pid;
        insertEntry(eventPid, ntohl(data->saddr), ntohs(data->sport),
                    ntohl(data->daddr), ntohs(data->dport), proto);
    }
}

void EtwProcessTracker::insertEntry(uint32_t pid, uint32_t srcIp, uint16_t srcPort,
                                     uint32_t dstIp, uint16_t dstPort, uint8_t proto) {
    if (pid == 0) return;

    auto now = std::chrono::steady_clock::now();
    ConnectionId connId;
    connId.srcIp = ConnectionId::fromIPv4(srcIp);
    connId.dstIp = ConnectionId::fromIPv4(dstIp);
    connId.srcPort = srcPort;
    connId.dstPort = dstPort;
    connId.proto = proto;

    QWriteLocker lock(&m_mapLock);

    m_connMap[connId] = {pid, now};

    uint32_t portKey = (static_cast<uint32_t>(proto) << 16) | srcPort;
    m_portMap[portKey] = {pid, now};

    if (static_cast<int>(m_connMap.size()) > kMaxEntries)
        cleanup();
}

void EtwProcessTracker::cleanup() {
    auto now = std::chrono::steady_clock::now();
    for (auto it = m_connMap.begin(); it != m_connMap.end(); ) {
        auto age = std::chrono::duration_cast<std::chrono::seconds>(
            now - it->second.timestamp).count();
        if (age > kExpirySeconds) it = m_connMap.erase(it);
        else ++it;
    }
    for (auto it = m_portMap.begin(); it != m_portMap.end(); ) {
        auto age = std::chrono::duration_cast<std::chrono::seconds>(
            now - it->second.timestamp).count();
        if (age > kExpirySeconds) it = m_portMap.erase(it);
        else ++it;
    }
}

uint32_t EtwProcessTracker::pidForConnection(const QString &srcIp, uint16_t srcPort,
                                              const QString &dstIp, uint16_t dstPort,
                                              uint8_t proto) const {
    ConnectionId connId = SessionKeyStore::makeConnId(srcIp, srcPort, dstIp, dstPort, proto);

    QReadLocker lock(&m_mapLock);
    auto it = m_connMap.find(connId);
    if (it != m_connMap.end())
        return it->second.pid;
    return 0;
}

uint32_t EtwProcessTracker::pidForLocalPort(uint16_t localPort, uint8_t proto) const {
    uint32_t portKey = (static_cast<uint32_t>(proto) << 16) | localPort;
    QReadLocker lock(&m_mapLock);
    auto it = m_portMap.find(portKey);
    if (it != m_portMap.end())
        return it->second.pid;
    return 0;
}

int EtwProcessTracker::entryCount() const {
    QReadLocker lock(&m_mapLock);
    return static_cast<int>(m_connMap.size());
}

void EtwProcessTracker::run() {
    m_running.store(true);

    static const wchar_t *sessionName = L"StrikeWireNetTrace";

    size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(sessionName) + 1) * sizeof(wchar_t) + 1024;
    auto *props = static_cast<EVENT_TRACE_PROPERTIES *>(calloc(1, propSize));
    props->Wnode.BufferSize = static_cast<ULONG>(propSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    ControlTraceW(0, sessionName, props, EVENT_TRACE_CONTROL_STOP);

    ULONG status = StartTraceW(&m_sessionHandle, sessionName, props);
    if (status != ERROR_SUCCESS) {
        Logger::instance().warn(QString("ETW StartTrace failed: %1").arg(status));
        free(props);
        m_running.store(false);
        return;
    }

    status = EnableTraceEx2(m_sessionHandle, &kKernelNetworkGuid,
                            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr);
    if (status != ERROR_SUCCESS) {
        Logger::instance().warn(QString("ETW EnableTraceEx2 failed: %1").arg(status));
        ControlTraceW(m_sessionHandle, nullptr, props, EVENT_TRACE_CONTROL_STOP);
        free(props);
        m_running.store(false);
        return;
    }

    free(props);

    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LoggerName = const_cast<LPWSTR>(sessionName);
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = eventCallback;

    m_traceHandle = OpenTraceW(&logFile);
    if (m_traceHandle == INVALID_PROCESSTRACE_HANDLE) {
        Logger::instance().warn("ETW OpenTrace failed");
        m_running.store(false);
        return;
    }

    ProcessTrace(&m_traceHandle, 1, nullptr, nullptr);

    m_running.store(false);
    Logger::instance().info("ETW process tracker stopped");
}
