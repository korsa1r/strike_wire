#pragma once

#include <QObject>
#include <QTcpSocket>
#include <QTimer>
#include <QByteArray>
#include <QQueue>
#include <cstdint>

#include <openssl/ssl.h>
#include <openssl/bio.h>

class CertificateCache;

struct InterceptEntry {
    QByteArray data;
    bool fromClient;
    int entryId;
};

class TlsProxyConnection : public QObject {
    Q_OBJECT
public:
    TlsProxyConnection(QTcpSocket *clientSocket,
                        CertificateCache *certCache,
                        uint16_t altPort,
                        int connectionId,
                        bool interceptMode,
                        uint16_t originalDstPort,
                        const QStringList &exclusions = {},
                        QObject *parent = nullptr);
    ~TlsProxyConnection() override;

    void start();
    int  connectionId() const { return m_connId; }
    QString hostname() const { return m_hostname; }
    uint16_t clientPort() const { return m_clientPort; }
    const QByteArray &negotiatedAlpn() const { return m_negotiatedAlpn; }

    void setInterceptMode(bool enabled) { m_interceptMode = enabled; }

    void forwardPendingEntry(int entryId);
    void dropPendingEntry(int entryId);
    void editForwardPendingEntry(int entryId, const QByteArray &modified);

signals:
    void decryptedData(const QByteArray &data, const QString &hostname,
                       bool fromClient, const QString &srcIp,
                       uint16_t srcPort, const QString &dstIp,
                       uint16_t dstPort, int connectionId);
    void connectionError(const QString &hostname, const QString &error);
    void connectionEstablished(const QString &hostname);
    void finished();
    void dataIntercepted(int connectionId, const QByteArray &data,
                         bool fromClient, const QString &hostname,
                         int entryId);

private slots:
    void onClientReadable();
    void onServerReadable();
    void onClientDisconnected();
    void onServerDisconnected();
    void onServerConnected();

private:
    enum class State {
        ReadingClientHello,
        ConnectingToServer,
        ServerTlsHandshake,
        ClientTlsHandshake,
        Relaying,
        Passthrough,
        Closed
    };

    bool matchesExclusion(const QString &hostname) const;

    bool driveServerHandshake();
    bool driveClientHandshake();
    void relayClientToServer();
    void relayServerToClient();

    void flushBioToSocket(BIO *writeBio, QTcpSocket *socket);
    void feedSocketToBio(QTcpSocket *socket, BIO *readBio);

    void forwardEntry(const InterceptEntry &entry);
    void cleanup();

    State m_state = State::ReadingClientHello;
    int   m_connId;
    bool  m_interceptMode = false;

    QTcpSocket *m_clientSocket  = nullptr;
    SSL_CTX    *m_clientSslCtx  = nullptr;
    SSL        *m_clientSsl     = nullptr;
    BIO        *m_clientReadBio = nullptr;
    BIO        *m_clientWriteBio = nullptr;

    QTcpSocket *m_serverSocket  = nullptr;
    SSL_CTX    *m_serverSslCtx  = nullptr;
    SSL        *m_serverSsl     = nullptr;
    BIO        *m_serverReadBio = nullptr;
    BIO        *m_serverWriteBio = nullptr;

    QString  m_hostname;
    QString  m_originalDstIp;
    uint16_t m_originalDstPort = 443;
    QString  m_clientIp;
    uint16_t m_clientPort = 0;
    uint16_t m_altPort    = 0;

    CertificateCache *m_certCache;
    QByteArray        m_clientHelloBuffer;

    QQueue<InterceptEntry> m_pendingQueue;
    int m_nextEntryId = 1;

    QByteArray m_negotiatedAlpn;
    QTimer    *m_handshakeTimer = nullptr;
    QStringList m_exclusions;
    bool m_passthroughMode = false;
};
