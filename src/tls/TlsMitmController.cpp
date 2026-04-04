#include "TlsMitmController.h"
#include "CertificateAuthority.h"
#include "CertificateCache.h"
#include "TlsProxyServer.h"
#include "TlsRedirector.h"
#include "parsers/HttpParser.h"
#include "parsers/Http2Parser.h"
#include "capture/ProcessResolver.h"
#include "settings/AppSettings.h"
#include "log/Logger.h"
#include "utils/Limits.h"

#include <QDateTime>

TlsMitmController::TlsMitmController(QObject *parent)
    : QObject(parent)
{
    m_ca = std::make_unique<CertificateAuthority>();
    m_batch.reserve(Limits::Tls::kMitmBatchReserve);

    m_flushTimer = new QTimer(this);
    m_flushTimer->setInterval(Limits::Tls::kMitmFlushIntervalMs);
    connect(m_flushTimer, &QTimer::timeout, this, &TlsMitmController::flushBatch);
}

TlsMitmController::~TlsMitmController()
{
    stop();
}

CertificateAuthority *TlsMitmController::ca() const
{
    return m_ca.get();
}

bool TlsMitmController::isCaInstalled() const
{
    return m_ca && m_ca->isInitialized() && m_ca->isInstalledInWindows();
}

uint16_t TlsMitmController::proxyPort() const
{
    return m_proxy ? m_proxy->listenPort() : 0;
}

uint16_t TlsMitmController::altPortBase() const
{
    return m_redirector ? m_redirector->altPortBase() : 0;
}

int TlsMitmController::tlsPortCount() const
{
    return AppSettings::instance().tlsInterceptPorts.size();
}

bool TlsMitmController::start()
{
    if (m_active.load()) return true;

    if (!m_ca->isInitialized()) {
        if (!m_ca->initialize()) {
            Logger::instance().error("TLS MITM: CA init failed: " + m_ca->errorString());
            emit tlsError("Failed to initialize CA: " + m_ca->errorString());
            return false;
        }
        emit caInitialized();
    }

    if (!m_ca->isInstalledInWindows()) {
        if (!m_ca->installToWindows()) {
            Logger::instance().error("TLS MITM: CA not in trust store: " + m_ca->errorString());
            emit tlsError("CA not in trust store. Install it via TLS menu first.\n"
                          + m_ca->errorString());
            return false;
        }
    }

    m_certCache = std::make_unique<CertificateCache>(m_ca.get());

    m_redirectThread = new QThread(this);
    m_redirector = new TlsRedirector;
    m_redirector->moveToThread(m_redirectThread);

    connect(m_redirector, &TlsRedirector::redirectError,
            this, [this](const QString &err) {
                emit tlsError("Redirector: " + err);
                stop();
            });

    m_proxyThread = new QThread(this);
    m_proxy = new TlsProxyServer(m_certCache.get());
    m_proxy->moveToThread(m_proxyThread);

    connect(m_proxy, &TlsProxyServer::decryptedData,
            this, &TlsMitmController::onDecryptedData);
    connect(m_proxy, &TlsProxyServer::connectionError,
            this, &TlsMitmController::onConnectionError);
    connect(m_proxy, &TlsProxyServer::connectionEstablished,
            this, [](const QString &hostname) {
        Logger::instance().info("TLS MITM connected: " + hostname);
    });
    connect(m_proxy, &TlsProxyServer::connectionCountChanged,
            this, &TlsMitmController::connectionCountChanged);
    connect(m_proxy, &TlsProxyServer::dataIntercepted,
            this, &TlsMitmController::dataIntercepted);
    connect(m_proxy, &TlsProxyServer::connectionMapped,
            this, &TlsMitmController::tlsConnectionMapped);
    connect(m_proxy, &TlsProxyServer::connectionUnmapped,
            this, &TlsMitmController::tlsConnectionUnmapped);

    m_proxyThread->start();

    bool proxyStarted = false;
    QMetaObject::invokeMethod(m_proxy, [this, &proxyStarted]() {
        proxyStarted = m_proxy->start();
    }, Qt::BlockingQueuedConnection);

    if (!proxyStarted) {
        Logger::instance().error("TLS MITM: proxy server failed to start");
        emit tlsError("Failed to start TLS proxy server");
        stop();
        return false;
    }

    uint16_t proxyPort = m_proxy->listenPort();
    QVector<uint16_t> tlsPorts = AppSettings::instance().tlsInterceptPorts;
    m_proxy->setExclusions(AppSettings::instance().tlsMitmExclusions);

    m_redirectThread->start();

    bool redirectStarted = false;
    QMetaObject::invokeMethod(m_redirector, [this, &redirectStarted, proxyPort, tlsPorts]() {
        redirectStarted = m_redirector->start(proxyPort, tlsPorts);
    }, Qt::BlockingQueuedConnection);

    m_proxy->setRedirector(m_redirector);
    m_proxy->setAltPort(m_redirector->altPortBase());

    if (!redirectStarted) {
        Logger::instance().error("TLS MITM: redirector failed to start");
        emit tlsError("Failed to start TLS redirector (need admin privileges)");
        stop();
        return false;
    }

    QMetaObject::invokeMethod(m_redirector, &TlsRedirector::redirectLoop,
                              Qt::QueuedConnection);

    m_active.store(true);
    m_flushTimer->start();
    Logger::instance().info("TLS MITM controller started");
    emit activeChanged(true);
    return true;
}

void TlsMitmController::stop()
{
    if (!m_active.load() && !m_redirector && !m_proxy)
        return;

    Logger::instance().info("TLS MITM controller stopping");
    m_active.store(false);
    m_flushTimer->stop();

    if (m_redirector) {
        m_redirector->stop();
    }
    if (m_redirectThread) {
        m_redirectThread->quit();
        m_redirectThread->wait(Limits::kThreadShutdownMs);
    }

    if (m_proxy) {
        QMetaObject::invokeMethod(m_proxy, &TlsProxyServer::stop,
                                  Qt::BlockingQueuedConnection);
    }
    if (m_proxyThread) {
        m_proxyThread->quit();
        m_proxyThread->wait(Limits::kThreadShutdownMs);
    }

    delete m_redirector;  m_redirector = nullptr;
    delete m_redirectThread; m_redirectThread = nullptr;
    delete m_proxy;       m_proxy = nullptr;
    delete m_proxyThread; m_proxyThread = nullptr;

    m_certCache.reset();
    m_hpackDecoders.clear();

    flushBatch();

    emit activeChanged(false);
    emit connectionCountChanged(0);
}

void TlsMitmController::onDecryptedData(
    const QByteArray &data, const QString &hostname,
    bool fromClient, const QString &srcIp,
    uint16_t srcPort, const QString &dstIp,
    uint16_t dstPort, int connectionId)
{
    auto pkt = std::make_shared<Packet>();
    pkt->rawData       = data;
    pkt->index         = m_sharedCounter ? m_sharedCounter->fetch_add(1, std::memory_order_relaxed) + 1 : 0;
    pkt->timestamp     = QDateTime::currentDateTime();
    pkt->srcIp         = fromClient ? srcIp : dstIp;
    pkt->dstIp         = fromClient ? dstIp : srcIp;
    pkt->srcPort       = fromClient ? srcPort : dstPort;
    pkt->dstPort       = fromClient ? dstPort : srcPort;
    pkt->outbound      = fromClient;
    pkt->isSynthetic   = true;
    pkt->isDecrypted   = true;
    pkt->tlsHostname   = hostname;
    pkt->tlsConnectionId = connectionId;
    pkt->protocolFlags = Packet::kProtoTLS | Packet::kProtoTCP | Packet::kProtoIPv4;

    if (m_processResolver) {
        uint16_t clientPort = fromClient ? srcPort : dstPort;
        auto info = m_processResolver->resolveThreadSafe(clientPort, 6);
        pkt->pid = info.pid;
        pkt->processName = info.name;
    }

    if (!data.isEmpty()) {
        const auto *rawPtr = reinterpret_cast<const uint8_t *>(data.constData());
        HttpParser::parse(rawPtr, data.size(), 0, *pkt);
        if (!(pkt->protocolFlags & Packet::kProtoHTTP)) {
            if (Http2Parser::looksLikeHttp2(rawPtr, data.size())) {
                int64_t decoderKey = (static_cast<int64_t>(connectionId) << 1) | (fromClient ? 0 : 1);
                auto &decoder = m_hpackDecoders[decoderKey];
                if (!decoder)
                    decoder = std::make_shared<HpackDecoder>();
                Http2Parser::parse(rawPtr, data.size(), 0, *pkt, decoder.get());
            }
        }
    }

    if (pkt->protocolFlags & Packet::kProtoHTTP) {
        pkt->protocol = "HTTPS";
    } else if (pkt->protocol.isEmpty()) {
        pkt->protocol = "TLS";
    }

    m_batch.push_back(std::move(pkt));

    if (m_batch.size() >= Limits::Tls::kMitmBatchReserve)
        flushBatch();
}

void TlsMitmController::onConnectionError(const QString &hostname, const QString &error)
{
    Logger::instance().error("TLS connection error [" + hostname + "]: " + error);
    emit tlsError(hostname + ": " + error);
}

void TlsMitmController::flushBatch()
{
    if (m_batch.empty()) return;
    std::vector<std::shared_ptr<Packet>> out;
    out.swap(m_batch);
    emit syntheticPacketsBatch(std::move(out));
    m_batch.reserve(Limits::Tls::kMitmBatchReserve);
}

void TlsMitmController::setInterceptMode(bool enabled)
{
    if (m_proxy)
        m_proxy->setInterceptMode(enabled);
}

void TlsMitmController::forwardTlsIntercepted(int connectionId, int entryId)
{
    if (m_proxy)
        QMetaObject::invokeMethod(m_proxy, [this, connectionId, entryId]() {
            m_proxy->forwardInterceptedData(connectionId, entryId);
        }, Qt::QueuedConnection);
}

void TlsMitmController::dropTlsIntercepted(int connectionId, int entryId)
{
    if (m_proxy)
        QMetaObject::invokeMethod(m_proxy, [this, connectionId, entryId]() {
            m_proxy->dropInterceptedData(connectionId, entryId);
        }, Qt::QueuedConnection);
}

void TlsMitmController::editForwardTlsIntercepted(int connectionId, int entryId, const QByteArray &data)
{
    if (m_proxy)
        QMetaObject::invokeMethod(m_proxy, [this, connectionId, entryId, data]() {
            m_proxy->editForwardInterceptedData(connectionId, entryId, data);
        }, Qt::QueuedConnection);
}
