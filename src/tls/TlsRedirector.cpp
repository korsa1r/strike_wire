#include "TlsRedirector.h"
#include "log/Logger.h"
#include "utils/Limits.h"
#include <cstring>

static void swapAddresses(PWINDIVERT_IPHDR ip)
{
    uint32_t tmp = ip->DstAddr;
    ip->DstAddr = ip->SrcAddr;
    ip->SrcAddr = tmp;
}

static void swapAddresses(PWINDIVERT_IPV6HDR ip6)
{
    uint32_t tmp[4];
    memcpy(tmp, ip6->DstAddr, 16);
    memcpy(ip6->DstAddr, ip6->SrcAddr, 16);
    memcpy(ip6->SrcAddr, tmp, 16);
}

static bool isLoopbackAddr(PWINDIVERT_IPHDR ip)
{
    return ip->DstAddr == 0x0100007F;
}

static bool isLoopbackAddr(PWINDIVERT_IPV6HDR ip6)
{
    static const uint8_t lo6[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
    return memcmp(ip6->DstAddr, lo6, 16) == 0;
}

TlsRedirector::TlsRedirector(QObject *parent)
    : QObject(parent)
{
}

TlsRedirector::~TlsRedirector()
{
    stop();
}

bool TlsRedirector::start(uint16_t proxyPort, const QVector<uint16_t> &tlsPorts)
{
    if (m_running.load()) return true;
    m_proxyPort = proxyPort;
    uint32_t altBase = static_cast<uint32_t>(proxyPort) + Limits::Tls::kAltPortOffset;
    if (altBase + tlsPorts.size() > 65535)
        altBase = Limits::Tls::kAltPortFallback;
    m_altPortBase = static_cast<uint16_t>(altBase);
    m_tlsPorts = tlsPorts;

    QStringList dstClauses;
    QStringList srcClauses;
    QStringList altClauses;
    for (int i = 0; i < m_tlsPorts.size(); ++i) {
        uint16_t p = m_tlsPorts[i];
        uint16_t alt = m_altPortBase + i;
        dstClauses << QString("tcp.DstPort == %1").arg(p);
        srcClauses << QString("tcp.SrcPort == %1").arg(p);
        altClauses << QString("tcp.DstPort == %1").arg(alt);
    }

    QString dstMatch = dstClauses.join(" or ");
    QString srcMatch = srcClauses.join(" or ");
    QString altMatch = altClauses.join(" or ");

    QString filter = QString(
        "tcp and ("
        "  (outbound and (%1) and ip.DstAddr != 127.0.0.1) or"
        "  (outbound and tcp.SrcPort == %2) or"
        "  (outbound and (%3)) or"
        "  (inbound  and (%4))"
        ")"
    ).arg(dstMatch).arg(proxyPort).arg(altMatch).arg(srcMatch);

    QByteArray filterBytes = filter.toLatin1();
    m_handle = WinDivertOpen(filterBytes.constData(), WINDIVERT_LAYER_NETWORK, -1, 0);
    if (m_handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        QString msg = QString("WinDivert open failed for TLS redirector (error %1)").arg(err);
        Logger::instance().error(msg);
        emit redirectError(msg);
        return false;
    }

    m_running.store(true);
    return true;
}

void TlsRedirector::stop()
{
    bool wasRunning = m_running.exchange(false);
    if (!wasRunning && m_handle == INVALID_HANDLE_VALUE)
        return;

    QMutexLocker hlock(&m_handleMutex);
    if (m_handle != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(m_handle, WINDIVERT_SHUTDOWN_BOTH);
        WinDivertClose(m_handle);
        m_handle = INVALID_HANDLE_VALUE;
    }

    QMutexLocker plock(&m_portMapMutex);
    m_clientPortToOrigPort.clear();
}

uint16_t TlsRedirector::altPortForOriginal(uint16_t origPort) const
{
    for (int i = 0; i < m_tlsPorts.size(); ++i) {
        if (m_tlsPorts[i] == origPort)
            return m_altPortBase + i;
    }
    return m_altPortBase;
}

uint16_t TlsRedirector::originalPortForClient(uint16_t clientSrcPort) const
{
    QMutexLocker lock(&m_portMapMutex);
    auto it = m_clientPortToOrigPort.constFind(clientSrcPort);
    if (it == m_clientPortToOrigPort.constEnd())
        return 443;
    return it->origPort;
}

void TlsRedirector::removePortMapping(uint16_t clientPort)
{
    QMutexLocker lock(&m_portMapMutex);
    m_clientPortToOrigPort.remove(clientPort);
}

void TlsRedirector::sweepStaleMappings()
{
    auto now = std::chrono::steady_clock::now();
    if (now - m_lastSweep < std::chrono::seconds(Limits::Tls::kPortMappingSweepSeconds))
        return;
    m_lastSweep = now;

    QMutexLocker lock(&m_portMapMutex);
    auto it = m_clientPortToOrigPort.begin();
    while (it != m_clientPortToOrigPort.end()) {
        if (now - it->created > std::chrono::seconds(Limits::Tls::kPortMappingExpirySeconds))
            it = m_clientPortToOrigPort.erase(it);
        else
            ++it;
    }
}

void TlsRedirector::redirectLoop()
{
    alignas(16) char buffer[Limits::Capture::kMaxPacketSize];
    UINT recvLen = 0;
    WINDIVERT_ADDRESS addr;

    m_lastSweep = std::chrono::steady_clock::now();

    int insufficientBufferRetries = 0;
    while (m_running.load()) {
        if (!WinDivertRecv(m_handle, buffer, sizeof(buffer), &recvLen, &addr)) {
            if (!m_running.load()) break;
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA) {
                insufficientBufferRetries = 0;
                continue;
            }
            if (err == ERROR_INSUFFICIENT_BUFFER) {
                if (++insufficientBufferRetries >= Limits::Tls::kRedirectorMaxRetries) {
                    Logger::instance().error("TLS redirector: repeated ERROR_INSUFFICIENT_BUFFER, stopping");
                    break;
                }
                continue;
            }
            Logger::instance().error(QString("TLS redirector recv error: %1").arg(err));
            emit redirectError(QString("WinDivert recv error: %1").arg(err));
            break;
        }
        insufficientBufferRetries = 0;

        PWINDIVERT_IPHDR   ipHdr   = nullptr;
        PWINDIVERT_IPV6HDR ipv6Hdr = nullptr;
        PWINDIVERT_TCPHDR  tcpHdr  = nullptr;
        WinDivertHelperParsePacket(buffer, recvLen, &ipHdr, &ipv6Hdr,
                                   nullptr, nullptr, nullptr, &tcpHdr,
                                   nullptr, nullptr, nullptr, nullptr, nullptr);

        if (!tcpHdr || (!ipHdr && !ipv6Hdr)) {
            UINT sendLen = 0;
            WinDivertSend(m_handle, buffer, recvLen, &sendLen, &addr);
            continue;
        }

        uint16_t srcPort = ntohs(tcpHdr->SrcPort);
        uint16_t dstPort = ntohs(tcpHdr->DstPort);

        int tlsPortIdx = -1;
        for (int i = 0; i < m_tlsPorts.size(); ++i) {
            if (dstPort == m_tlsPorts[i]) { tlsPortIdx = i; break; }
        }

        int altPortIdx = -1;
        if (tlsPortIdx < 0) {
            for (int i = 0; i < m_tlsPorts.size(); ++i) {
                if (dstPort == m_altPortBase + i) { altPortIdx = i; break; }
            }
        }

        int srcTlsIdx = -1;
        for (int i = 0; i < m_tlsPorts.size(); ++i) {
            if (srcPort == m_tlsPorts[i]) { srcTlsIdx = i; break; }
        }

        auto applyRedirect = [&](auto ipHeader) {
            bool loopback = isLoopbackAddr(ipHeader);

            if (addr.Outbound) {
                if (tlsPortIdx >= 0 && !loopback) {
                    {
                        QMutexLocker lock(&m_portMapMutex);
                        m_clientPortToOrigPort[srcPort] = {dstPort, std::chrono::steady_clock::now()};
                    }
                    swapAddresses(ipHeader);
                    tcpHdr->DstPort = htons(m_proxyPort);
                    addr.Outbound = FALSE;
                }
                else if (srcPort == m_proxyPort) {
                    uint16_t origPort;
                    {
                        QMutexLocker lock(&m_portMapMutex);
                        auto it = m_clientPortToOrigPort.constFind(dstPort);
                        origPort = (it != m_clientPortToOrigPort.constEnd()) ? it->origPort : 443;
                    }
                    swapAddresses(ipHeader);
                    tcpHdr->SrcPort = htons(origPort);
                    addr.Outbound = FALSE;
                }
                else if (altPortIdx >= 0) {
                    tcpHdr->DstPort = htons(m_tlsPorts[altPortIdx]);
                }
            }
            else {
                if (srcTlsIdx >= 0) {
                    tcpHdr->SrcPort = htons(m_altPortBase + srcTlsIdx);
                }
            }
        };

        if (ipHdr)
            applyRedirect(ipHdr);
        else if (ipv6Hdr)
            applyRedirect(ipv6Hdr);

        WinDivertHelperCalcChecksums(buffer, recvLen, &addr, 0);
        UINT sendLen = 0;
        WinDivertSend(m_handle, buffer, recvLen, &sendLen, &addr);

        sweepStaleMappings();
    }
}
