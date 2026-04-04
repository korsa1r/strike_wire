#pragma once

#include <QObject>
#include <QTcpServer>
#include <QMutex>
#include <QSet>
#include <memory>
#include <atomic>
#include "utils/Limits.h"

class CertificateCache;
class TlsProxyConnection;
class TlsRedirector;

class TlsProxyServer : public QObject {
    Q_OBJECT
public:
    explicit TlsProxyServer(CertificateCache *certCache,
                            QObject *parent = nullptr);
    ~TlsProxyServer() override;

    bool start();
    void stop();

    uint16_t listenPort() const;

    void setAltPort(uint16_t port) { m_altPort = port; }
    uint16_t altPort() const { return m_altPort; }

    void setRedirector(TlsRedirector *redir) { m_redirector = redir; }

    void setInterceptMode(bool enabled) { m_interceptMode.store(enabled); }
    bool interceptMode() const { return m_interceptMode.load(); }

    void setExclusions(const QStringList &list) { m_exclusions = list; }

signals:
    void decryptedData(const QByteArray &data, const QString &hostname,
                       bool fromClient, const QString &srcIp,
                       uint16_t srcPort, const QString &dstIp,
                       uint16_t dstPort, int connectionId);
    void connectionError(const QString &hostname, const QString &error);
    void connectionEstablished(const QString &hostname);
    void connectionClosed(const QString &hostname);
    void connectionCountChanged(int count);

    void dataIntercepted(int connectionId, const QByteArray &data,
                         bool fromClient, const QString &hostname,
                         int entryId);
    void connectionMapped(uint16_t clientPort, int connId);
    void connectionUnmapped(uint16_t clientPort);

public slots:
    void forwardInterceptedData(int connectionId, int entryId);
    void dropInterceptedData(int connectionId, int entryId);
    void editForwardInterceptedData(int connectionId, int entryId, const QByteArray &modified);

private slots:
    void onNewConnection();
    void onConnectionFinished();

private:
    QTcpServer       *m_server      = nullptr;
    CertificateCache *m_certCache   = nullptr;
    TlsRedirector    *m_redirector  = nullptr;
    uint16_t          m_altPort     = 0;
    static constexpr int kMaxConnections = Limits::Tls::kMaxProxyConnections;
    QSet<TlsProxyConnection *> m_connections;
    mutable QMutex m_connectionsMutex;
    int64_t m_nextConnId = 1;
    std::atomic<bool> m_interceptMode{false};
    QStringList m_exclusions;
};
