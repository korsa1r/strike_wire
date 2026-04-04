#include "CaptureEngine.h"
#include "log/Logger.h"
#include "settings/AppSettings.h"
#include "utils/Limits.h"
#include <QDateTime>
#include <QElapsedTimer>

CaptureEngine::CaptureEngine(QObject *parent) : QObject(parent) {
    m_ownPid = GetCurrentProcessId();
}

CaptureEngine::~CaptureEngine() {
    stopCapture();
}

void CaptureEngine::setMitmPortExclusions(uint16_t proxyPort, uint16_t altPortBase, int altPortCount,
                                           const QVector<uint16_t> &tlsPorts)
{
    m_mitmProxyPort = proxyPort;
    m_mitmAltPortBase = altPortBase;
    m_mitmAltPortCount = altPortCount;
    m_mitmTlsPorts = tlsPorts;
}

void CaptureEngine::clearMitmPortExclusions()
{
    m_mitmProxyPort = 0;
    m_mitmAltPortBase = 0;
    m_mitmAltPortCount = 0;
    m_mitmTlsPorts.clear();
}

void CaptureEngine::setTlsPortMapping(uint16_t clientPort, int connId)
{
    QWriteLocker lock(&m_tlsPortMapLock);
    m_portToTlsConnId[clientPort] = connId;
}

void CaptureEngine::removeTlsPortMapping(uint16_t clientPort)
{
    QWriteLocker lock(&m_tlsPortMapLock);
    m_portToTlsConnId.remove(clientPort);
}

bool CaptureEngine::isMitmInternalPacket(const Packet &pkt) const
{
    if (m_mitmProxyPort == 0) return false;

    if (pkt.srcPort == m_mitmProxyPort || pkt.dstPort == m_mitmProxyPort)
        return true;

    if (m_mitmAltPortCount > 0) {
        uint16_t lo = m_mitmAltPortBase;
        uint16_t hi = m_mitmAltPortBase + static_cast<uint16_t>(m_mitmAltPortCount);
        if ((pkt.srcPort >= lo && pkt.srcPort < hi) ||
            (pkt.dstPort >= lo && pkt.dstPort < hi))
            return true;
    }

    bool isLoopback = pkt.srcIp.startsWith("127.") || pkt.dstIp.startsWith("127.")
                   || pkt.srcIp == "::1" || pkt.dstIp == "::1"
                   || pkt.srcIp.startsWith("::ffff:127.") || pkt.dstIp.startsWith("::ffff:127.");

    if (isLoopback) {
        for (uint16_t tp : m_mitmTlsPorts) {
            if (pkt.srcPort == tp || pkt.dstPort == tp)
                return true;
        }
    }

    return false;
}

bool CaptureEngine::setCaptureFilter(const QString &filter) {
    m_filterError.clear();
    QString expr = filter.trimmed();
    if (expr.isEmpty()) {
        m_captureFilter = "true";
        m_appFilter.compile(QString());
        return true;
    }

    if (!m_appFilter.compile(expr)) {
        m_filterError = m_appFilter.errorString().isEmpty()
            ? QStringLiteral("Invalid filter expression") : m_appFilter.errorString();
        return false;
    }

    QString wdFilter = m_appFilter.toWinDivertFilter();

    const char *errorStr = nullptr;
    UINT errorPos = 0;
    QByteArray filterBytes = wdFilter.toLatin1();
    if (!WinDivertHelperCompileFilter(filterBytes.constData(),
                                       WINDIVERT_LAYER_NETWORK,
                                       nullptr, 0, &errorStr, &errorPos)) {
        m_filterError = QString("WinDivert filter compile error at pos %1: %2")
            .arg(errorPos).arg(errorStr ? errorStr : "unknown");
        Logger::instance().warn(m_filterError);
        return false;
    }

    m_captureFilter = wdFilter;
    return true;
}

void CaptureEngine::startCapture() {
    if (m_running.load()) return;

    QByteArray filterBytes = m_captureFilter.toLatin1();
    UINT64 flags = m_sniffMode.load() ? WINDIVERT_FLAG_SNIFF : 0;
    m_handle = WinDivertOpen(filterBytes.constData(), WINDIVERT_LAYER_NETWORK, 0, flags);
    if (m_handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        QString msg;
        switch (err) {
            case ERROR_ACCESS_DENIED:
                msg = "Access denied. Run as Administrator.";
                break;
            case 577:
                msg = "WinDivert driver blocked. Check that WinDivert64.sys is present and signed.";
                break;
            default:
                msg = QString("WinDivertOpen failed (error %1)").arg(err);
                break;
        }
        Logger::instance().error(msg);
        emit captureError(msg);
        return;
    }

    if (!WinDivertSetParam(m_handle, WINDIVERT_PARAM_QUEUE_LENGTH, AppSettings::instance().windivertQueueLen))
        Logger::instance().warn(QString("Failed to set QUEUE_LENGTH (error %1)").arg(GetLastError()));
    if (!WinDivertSetParam(m_handle, WINDIVERT_PARAM_QUEUE_SIZE, AppSettings::instance().windivertQueueSize))
        Logger::instance().warn(QString("Failed to set QUEUE_SIZE (error %1)").arg(GetLastError()));
    if (!WinDivertSetParam(m_handle, WINDIVERT_PARAM_QUEUE_TIME, AppSettings::instance().windivertQueueTime))
        Logger::instance().warn(QString("Failed to set QUEUE_TIME (error %1)").arg(GetLastError()));

    m_running.store(true);
    m_paused.store(false);
    m_parserChain.clearStreamCache();
    m_processResolver.startFlowCapture();
    captureLoop();
    m_processResolver.stopFlowCapture();

    {
        QMutexLocker lock(&m_handleMutex);
        if (m_handle != INVALID_HANDLE_VALUE) {
            WinDivertClose(m_handle);
            m_handle = INVALID_HANDLE_VALUE;
        }
    }

    emit captureStopped();
}

void CaptureEngine::stopCapture() {
    bool wasRunning = m_running.exchange(false);
    if (!wasRunning) return;

    QMutexLocker lock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(m_handle, WINDIVERT_SHUTDOWN_BOTH);
    }
}

void CaptureEngine::setPaused(bool paused) {
    m_paused.store(paused);
}

void CaptureEngine::captureLoop() {
    std::vector<uint8_t> buffer(Limits::Capture::kMaxPacketSize);
    UINT recvLen = 0;
    WINDIVERT_ADDRESS addr;

    std::vector<std::shared_ptr<Packet>> batch;
    batch.reserve(Limits::Capture::kBatchReserve);
    QElapsedTimer flushTimer;
    flushTimer.start();

    QDateTime cachedTimestamp = QDateTime::currentDateTime();
    int timestampCounter = 0;
    QElapsedTimer timestampTimer;
    timestampTimer.start();

    while (m_running.load()) {
        {
            QMutexLocker unresolvedLock(&m_unresolvedMutex);
            if (!m_unresolvedRetries.empty()) {
                auto it = m_unresolvedRetries.begin();
                while (it != m_unresolvedRetries.end()) {
                    auto info = m_processResolver.resolve(it->localPort, it->proto);
                    if (info.pid != 0) {
                        emit processResolved(it->packetIndex, info.pid, info.name);
                        it = m_unresolvedRetries.erase(it);
                    } else if (++it->attempts >= Limits::Capture::kProcessResolveMaxRetries) {
                        it = m_unresolvedRetries.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }

        if (!batch.empty() && flushTimer.elapsed() >= Limits::Capture::kFlushIntervalMs) {
            emit packetsBatch(std::move(batch));
            batch.clear();
            batch.reserve(Limits::Capture::kBatchReserve);
            flushTimer.restart();
        }

        if (!WinDivertRecv(m_handle, buffer.data(), static_cast<UINT>(buffer.size()), &recvLen, &addr)) {
            if (m_running.load()) {
                DWORD err = GetLastError();
                if (err == ERROR_NO_DATA || err == ERROR_INSUFFICIENT_BUFFER)
                    continue;
                QString msg = QString("WinDivertRecv failed (error %1)").arg(err);
                Logger::instance().error(msg);
                emit captureError(msg);
            }
            break;
        }

        auto pkt = std::make_shared<Packet>();
        pkt->rawData = QByteArray(reinterpret_cast<const char *>(buffer.data()),
                                  static_cast<int>(recvLen));
        pkt->addr = addr;
        pkt->index = m_sharedCounter ? m_sharedCounter->fetch_add(1, std::memory_order_relaxed) + 1 : 0;
        if (++timestampCounter >= Limits::Capture::kTimestampRefreshCount || timestampTimer.elapsed() >= Limits::Capture::kTimestampCacheMs) {
            cachedTimestamp = QDateTime::currentDateTime();
            timestampCounter = 0;
            timestampTimer.restart();
        }
        pkt->timestamp = cachedTimestamp;
        pkt->outbound = addr.Outbound;

        m_parserChain.parse(*pkt);

        if (isMitmInternalPacket(*pkt)) {
            if (!m_sniffMode.load()) {
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, buffer.data(), recvLen, &sendLen, &addr))
                    Logger::instance().warn(QString("WinDivertSend failed for MITM packet (error %1)").arg(GetLastError()));
            }
            continue;
        }

        {
            QReadLocker lock(&m_tlsPortMapLock);
            auto it = m_portToTlsConnId.constFind(pkt->srcPort);
            if (it == m_portToTlsConnId.constEnd())
                it = m_portToTlsConnId.constFind(pkt->dstPort);
            if (it != m_portToTlsConnId.constEnd())
                pkt->tlsConnectionId = it.value();
        }

        {
            uint8_t ipProto = 0;
            if (pkt->protocolFlags & Packet::kProtoTCP)        ipProto = 6;
            else if (pkt->protocolFlags & Packet::kProtoUDP)   ipProto = 17;
            else if (pkt->protocolFlags & Packet::kProtoICMP)  ipProto = 1;
            else if (pkt->protocolFlags & Packet::kProtoICMPv6) ipProto = 58;

            if (ipProto != 0) {
                uint16_t localPort = pkt->outbound ? pkt->srcPort : pkt->dstPort;
                auto info = m_processResolver.resolve(localPort, ipProto);
                pkt->pid = info.pid;
                pkt->processName = info.name;
                if (info.pid == 0) {
                    QMutexLocker unresolvedLock(&m_unresolvedMutex);
                    if (m_unresolvedRetries.size() < Limits::Capture::kMaxUnresolvedRetries)
                        m_unresolvedRetries.push_back({pkt->index, localPort, ipProto, 0});
                }
            }
        }

        if (pkt->pid == m_ownPid && m_ownPid != 0) {
            if (!m_sniffMode.load()) {
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, buffer.data(), recvLen, &sendLen, &addr))
                    Logger::instance().warn(QString("WinDivertSend failed for own-pid packet (error %1)").arg(GetLastError()));
            }
            continue;
        }

        bool isSniff = m_sniffMode.load();

        if (!m_appFilter.isEmpty() && !m_appFilter.matches(*pkt)) {
            if (!isSniff) {
                auto *sendData = reinterpret_cast<uint8_t *>(pkt->rawData.data());
                UINT sendSize = static_cast<UINT>(pkt->rawData.size());
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, sendData, sendSize, &sendLen, &addr)) {
                    Logger::instance().warn(
                        QString("WinDivertSend failed for filtered packet (error %1)").arg(GetLastError()));
                }
            }
            continue;
        }

        bool shouldDrop = false;
        if (m_rulesEngine.hasActiveRules()) {
            auto *raw = reinterpret_cast<uint8_t *>(pkt->rawData.data());
            size_t rawLen = static_cast<size_t>(pkt->rawData.size());
            RuleVerdict verdict = m_rulesEngine.evaluate(*pkt, raw, rawLen);
            if (verdict == RuleVerdict::Drop) {
                shouldDrop = true;
            }
        }

        bool wasIntercepted = false;
        if (!shouldDrop) {
            auto *sendData = reinterpret_cast<uint8_t *>(pkt->rawData.data());
            UINT sendSize = static_cast<UINT>(pkt->rawData.size());

            if (!isSniff && m_interceptMode.load()) {
                bool shouldIntercept = m_interceptFilter.matches(*pkt);
                if (shouldIntercept) {
                    QMutexLocker qlock(&m_interceptQueueMutex);
                    InterceptedPacket ip;
                    ip.packet = pkt;
                    ip.rawData = pkt->rawData;
                    ip.addr = addr;
                    m_interceptQueue.push_back(std::move(ip));
                    int queueSize = static_cast<int>(m_interceptQueue.size());
                    qlock.unlock();

                    wasIntercepted = true;
                    pkt->isIntercepted = true;
                    emit packetIntercepted(pkt);
                    emit interceptQueueChanged(queueSize);
                } else {
                    UINT sendLen = 0;
                    if (!WinDivertSend(m_handle, sendData, sendSize, &sendLen, &addr)) {
                        Logger::instance().warn(
                            QString("WinDivertSend failed for passthrough packet (error %1)").arg(GetLastError()));
                    }
                }
            } else if (!isSniff) {
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, sendData, sendSize, &sendLen, &addr)) {
                    Logger::instance().warn(
                        QString("WinDivertSend failed for forwarded packet (error %1)").arg(GetLastError()));
                }
            }
        }

        if (m_paused.load())
            continue;

        batch.push_back(std::move(pkt));

        if (flushTimer.elapsed() >= Limits::Capture::kFlushIntervalMs) {
            emit packetsBatch(std::move(batch));
            batch.clear();
            batch.reserve(Limits::Capture::kBatchReserve);
            flushTimer.restart();
        }
    }

    if (!batch.empty()) {
        emit packetsBatch(std::move(batch));
    }
}

bool CaptureEngine::reinjectPacket(Packet &packet) {
    QMutexLocker lock(&m_handleMutex);
    if (m_handle == INVALID_HANDLE_VALUE) return false;

    QByteArray localCopy = packet.rawData;
    auto *data = reinterpret_cast<uint8_t *>(localCopy.data());
    UINT len = static_cast<UINT>(localCopy.size());

    WinDivertHelperCalcChecksums(data, len, &packet.addr, 0);

    UINT sendLen = 0;
    return WinDivertSend(m_handle, data, len, &sendLen, &packet.addr);
}

void CaptureEngine::setInterceptMode(bool enabled) {
    m_interceptMode.store(enabled);
    if (!enabled) {
        QMutexLocker lock(&m_interceptQueueMutex);
        QMutexLocker hlock(&m_handleMutex);
        bool canSend = !m_sniffMode.load() && m_handle != INVALID_HANDLE_VALUE;
        while (!m_interceptQueue.empty()) {
            auto &ip = m_interceptQueue.front();
            if (canSend) {
                auto *data = reinterpret_cast<uint8_t *>(ip.rawData.data());
                UINT len = static_cast<UINT>(ip.rawData.size());
                WinDivertHelperCalcChecksums(data, len, &ip.addr, 0);
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, data, len, &sendLen, &ip.addr))
                    Logger::instance().warn(QString("WinDivertSend failed during intercept flush (error %1)").arg(GetLastError()));
            }
            if (ip.packet) ip.packet->isIntercepted = false;
            m_interceptQueue.pop_front();
        }
        emit interceptQueueChanged(0);
    }
}

void CaptureEngine::forwardIntercepted() {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (m_interceptQueue.empty()) return;

    auto ip = std::move(m_interceptQueue.front());
    m_interceptQueue.pop_front();
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();

    QMutexLocker hlock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        auto *data = reinterpret_cast<uint8_t *>(ip.rawData.data());
        UINT len = static_cast<UINT>(ip.rawData.size());
        WinDivertHelperCalcChecksums(data, len, &ip.addr, 0);
        UINT sendLen = 0;
        if (!WinDivertSend(m_handle, data, len, &sendLen, &ip.addr))
            Logger::instance().warn(QString("WinDivertSend failed in forwardIntercepted (error %1)").arg(GetLastError()));
    }

    emit packetReleased(ip.packet);
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::dropIntercepted() {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (m_interceptQueue.empty()) return;
    auto ip = std::move(m_interceptQueue.front());
    m_interceptQueue.pop_front();
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();
    if (ip.packet) ip.packet->isIntercepted = false;
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::forwardInterceptedAt(int index) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (index < 0 || index >= static_cast<int>(m_interceptQueue.size())) return;

    auto it = m_interceptQueue.begin() + index;
    auto ip = std::move(*it);
    m_interceptQueue.erase(it);
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();

    QMutexLocker hlock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        auto *data = reinterpret_cast<uint8_t *>(ip.rawData.data());
        UINT len = static_cast<UINT>(ip.rawData.size());
        WinDivertHelperCalcChecksums(data, len, &ip.addr, 0);
        UINT sendLen = 0;
        if (!WinDivertSend(m_handle, data, len, &sendLen, &ip.addr))
            Logger::instance().warn(QString("WinDivertSend failed in forwardInterceptedAt (error %1)").arg(GetLastError()));
    }

    emit packetReleased(ip.packet);
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::dropInterceptedAt(int index) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (index < 0 || index >= static_cast<int>(m_interceptQueue.size())) return;
    m_interceptQueue.erase(m_interceptQueue.begin() + index);
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::editForwardIntercepted(const QByteArray &modifiedData) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (m_interceptQueue.empty()) return;

    auto ip = std::move(m_interceptQueue.front());
    m_interceptQueue.pop_front();
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();

    QByteArray data = modifiedData;
    QMutexLocker hlock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        auto *raw = reinterpret_cast<uint8_t *>(data.data());
        UINT len = static_cast<UINT>(data.size());
        WinDivertHelperCalcChecksums(raw, len, &ip.addr, 0);
        UINT sendLen = 0;
        if (!WinDivertSend(m_handle, raw, len, &sendLen, &ip.addr))
            Logger::instance().warn(QString("WinDivertSend failed in editForwardIntercepted (error %1)").arg(GetLastError()));
    }

    if (ip.packet) {
        ip.packet->rawData = modifiedData;
        emit packetReleased(ip.packet);
    }
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::editForwardInterceptedAt(int index, const QByteArray &modifiedData) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    if (index < 0 || index >= static_cast<int>(m_interceptQueue.size())) return;

    auto it = m_interceptQueue.begin() + index;
    auto ip = std::move(*it);
    m_interceptQueue.erase(it);
    int remaining = static_cast<int>(m_interceptQueue.size());
    qlock.unlock();

    QByteArray data = modifiedData;
    QMutexLocker hlock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        auto *raw = reinterpret_cast<uint8_t *>(data.data());
        UINT len = static_cast<UINT>(data.size());
        WinDivertHelperCalcChecksums(raw, len, &ip.addr, 0);
        UINT sendLen = 0;
        if (!WinDivertSend(m_handle, raw, len, &sendLen, &ip.addr))
            Logger::instance().warn(QString("WinDivertSend failed in editForwardInterceptedAt (error %1)").arg(GetLastError()));
    }

    if (ip.packet) {
        ip.packet->rawData = modifiedData;
        emit packetReleased(ip.packet);
    }
    emit interceptQueueChanged(remaining);
}

void CaptureEngine::forwardAllIntercepted() {
    QMutexLocker qlock(&m_interceptQueueMutex);
    std::deque<InterceptedPacket> toRelease;
    toRelease.swap(m_interceptQueue);
    qlock.unlock();

    bool canSend = !m_sniffMode.load();
    QMutexLocker hlock(&m_handleMutex);
    for (auto &ip : toRelease) {
        if (canSend && m_handle != INVALID_HANDLE_VALUE) {
            auto *data = reinterpret_cast<uint8_t *>(ip.rawData.data());
            UINT len = static_cast<UINT>(ip.rawData.size());
            WinDivertHelperCalcChecksums(data, len, &ip.addr, 0);
            UINT sendLen = 0;
            if (!WinDivertSend(m_handle, data, len, &sendLen, &ip.addr))
                Logger::instance().warn(QString("WinDivertSend failed in forwardAllIntercepted (error %1)").arg(GetLastError()));
        }
        if (ip.packet)
            ip.packet->isIntercepted = false;
    }
    hlock.unlock();

    emit interceptQueueChanged(0);
}

void CaptureEngine::dropAllIntercepted() {
    QMutexLocker qlock(&m_interceptQueueMutex);
    for (auto &ip : m_interceptQueue) {
        if (ip.packet) ip.packet->isIntercepted = false;
    }
    m_interceptQueue.clear();
    qlock.unlock();
    emit interceptQueueChanged(0);
}

void CaptureEngine::forwardInterceptedByPacket(std::shared_ptr<Packet> target) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    for (auto it = m_interceptQueue.begin(); it != m_interceptQueue.end(); ++it) {
        if (it->packet == target) {
            auto ip = std::move(*it);
            m_interceptQueue.erase(it);
            int remaining = static_cast<int>(m_interceptQueue.size());
            qlock.unlock();

            QMutexLocker hlock(&m_handleMutex);
            if (!m_sniffMode.load() && m_handle != INVALID_HANDLE_VALUE) {
                auto *data = reinterpret_cast<uint8_t *>(ip.rawData.data());
                UINT len = static_cast<UINT>(ip.rawData.size());
                WinDivertHelperCalcChecksums(data, len, &ip.addr, 0);
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, data, len, &sendLen, &ip.addr))
                    Logger::instance().warn(QString("WinDivertSend failed in forwardInterceptedByPacket (error %1)").arg(GetLastError()));
            }

            target->isIntercepted = false;
            emit interceptQueueChanged(remaining);
            return;
        }
    }
}

void CaptureEngine::dropInterceptedByPacket(std::shared_ptr<Packet> target) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    for (auto it = m_interceptQueue.begin(); it != m_interceptQueue.end(); ++it) {
        if (it->packet == target) {
            m_interceptQueue.erase(it);
            int remaining = static_cast<int>(m_interceptQueue.size());
            qlock.unlock();
            target->isIntercepted = false;
            emit interceptQueueChanged(remaining);
            return;
        }
    }
}

void CaptureEngine::editForwardInterceptedByPacket(std::shared_ptr<Packet> target,
                                                     const QByteArray &modifiedData) {
    QMutexLocker qlock(&m_interceptQueueMutex);
    for (auto it = m_interceptQueue.begin(); it != m_interceptQueue.end(); ++it) {
        if (it->packet == target) {
            auto ip = std::move(*it);
            m_interceptQueue.erase(it);
            int remaining = static_cast<int>(m_interceptQueue.size());
            qlock.unlock();

            QByteArray data = modifiedData;
            QMutexLocker hlock(&m_handleMutex);
            if (!m_sniffMode.load() && m_handle != INVALID_HANDLE_VALUE) {
                auto *raw = reinterpret_cast<uint8_t *>(data.data());
                UINT len = static_cast<UINT>(data.size());
                WinDivertHelperCalcChecksums(raw, len, &ip.addr, 0);
                UINT sendLen = 0;
                if (!WinDivertSend(m_handle, raw, len, &sendLen, &ip.addr))
                    Logger::instance().warn(QString("WinDivertSend failed in editForwardInterceptedByPacket (error %1)").arg(GetLastError()));
            }

            target->rawData = modifiedData;
            target->isIntercepted = false;
            emit interceptQueueChanged(remaining);
            return;
        }
    }
}

bool CaptureEngine::setInterceptFilter(const QString &expr) {
    m_interceptFilterError.clear();
    if (!m_interceptFilter.compile(expr)) {
        m_interceptFilterError = m_interceptFilter.errorString();
        return false;
    }
    return true;
}

QString CaptureEngine::interceptFilterError() const {
    return m_interceptFilterError;
}

int CaptureEngine::interceptQueueSize() const {
    QMutexLocker lock(&m_interceptQueueMutex);
    return static_cast<int>(m_interceptQueue.size());
}

bool CaptureEngine::sendCraftedPacket(const QByteArray &data, bool outbound) {
    QByteArray pkt = data;
    auto *raw = reinterpret_cast<uint8_t *>(pkt.data());
    UINT len = static_cast<UINT>(pkt.size());

    WINDIVERT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.Outbound = outbound ? 1 : 0;
    WinDivertHelperCalcChecksums(raw, len, &addr, 0);

    {
        QMutexLocker lock(&m_handleMutex);
        if (m_handle != INVALID_HANDLE_VALUE) {
            UINT sendLen = 0;
            return WinDivertSend(m_handle, raw, len, &sendLen, &addr);
        }
    }

    HANDLE tempHandle = WinDivertOpen("false", WINDIVERT_LAYER_NETWORK, 0, 0);
    if (tempHandle == INVALID_HANDLE_VALUE) {
        Logger::instance().error("sendCraftedPacket: failed to open temp WinDivert handle");
        return false;
    }

    UINT sendLen = 0;
    bool ok = WinDivertSend(tempHandle, raw, len, &sendLen, &addr);
    WinDivertClose(tempHandle);
    return ok;
}
