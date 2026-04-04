#pragma once

#include <QObject>
#include <QThread>
#include <QTimer>
#include <QHash>
#include <vector>
#include <memory>
#include <atomic>

#include "model/Packet.h"
#include "parsers/HpackDecoder.h"

class CertificateAuthority;
class CertificateCache;
class TlsProxyServer;
class TlsRedirector;

class TlsMitmController : public QObject {
    Q_OBJECT
public:
    explicit TlsMitmController(QObject *parent = nullptr);
    ~TlsMitmController() override;

    CertificateAuthority *ca() const;
    bool isActive() const { return m_active.load(); }

public slots:
    bool start();
    void stop();

signals:
    void syntheticPacketsBatch(std::vector<std::shared_ptr<Packet>> packets);
    void tlsError(const QString &error);
    void connectionCountChanged(int count);
    void activeChanged(bool active);
    void caInitialized();

    void dataIntercepted(int connectionId, const QByteArray &data,
                         bool fromClient, const QString &hostname,
                         int entryId);
    void tlsConnectionMapped(uint16_t clientPort, int connId);
    void tlsConnectionUnmapped(uint16_t clientPort);

public:
    void setInterceptMode(bool enabled);

    void forwardTlsIntercepted(int connectionId, int entryId);
    void dropTlsIntercepted(int connectionId, int entryId);
    void editForwardTlsIntercepted(int connectionId, int entryId, const QByteArray &data);

    bool isCaInstalled() const;
    void setPacketCounter(std::atomic<int> *counter) { m_sharedCounter = counter; }
    void setProcessResolver(class ProcessResolver *resolver) { m_processResolver = resolver; }

    uint16_t proxyPort() const;
    uint16_t altPortBase() const;
    int tlsPortCount() const;

private slots:
    void onDecryptedData(const QByteArray &data, const QString &hostname,
                         bool fromClient, const QString &srcIp,
                         uint16_t srcPort, const QString &dstIp,
                         uint16_t dstPort, int connectionId);
    void onConnectionError(const QString &hostname, const QString &error);
    void flushBatch();

private:
    std::unique_ptr<CertificateAuthority> m_ca;
    std::unique_ptr<CertificateCache>     m_certCache;

    QThread        *m_proxyThread    = nullptr;
    TlsProxyServer *m_proxy          = nullptr;

    QThread        *m_redirectThread = nullptr;
    TlsRedirector  *m_redirector     = nullptr;

    std::vector<std::shared_ptr<Packet>> m_batch;
    QTimer *m_flushTimer = nullptr;
    std::atomic<int> *m_sharedCounter = nullptr;

    std::atomic<bool> m_active{false};
    ProcessResolver  *m_processResolver = nullptr;

    QHash<int64_t, std::shared_ptr<HpackDecoder>> m_hpackDecoders;
};
