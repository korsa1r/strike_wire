#include "TlsProxyConnection.h"
#include "CertificateCache.h"
#include "SniExtractor.h"
#include "log/Logger.h"
#include "utils/Limits.h"

#include <QTimer>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifdef Q_OS_WIN
#  include <windows.h>
#  include <wincrypt.h>
#endif

static int s_alpnExIdx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);

static int alpnSelectCallback(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in, unsigned int inlen, void *)
{
    auto *self = static_cast<TlsProxyConnection *>(SSL_get_ex_data(ssl, s_alpnExIdx));
    if (!self || self->negotiatedAlpn().isEmpty())
        return SSL_TLSEXT_ERR_NOACK;

    const QByteArray &proto = self->negotiatedAlpn();
    const unsigned char *p = in;
    while (p < in + inlen) {
        unsigned char len = *p++;
        if (static_cast<int>(len) == proto.size()
            && memcmp(p, proto.constData(), len) == 0) {
            *out = p;
            *outlen = len;
            return SSL_TLSEXT_ERR_OK;
        }
        p += len;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

TlsProxyConnection::TlsProxyConnection(
    QTcpSocket *clientSocket,
    CertificateCache *certCache,
    uint16_t altPort,
    int connectionId,
    bool interceptMode,
    uint16_t originalDstPort,
    const QStringList &exclusions,
    QObject *parent)
    : QObject(parent)
    , m_connId(connectionId)
    , m_interceptMode(interceptMode)
    , m_clientSocket(clientSocket)
    , m_originalDstPort(originalDstPort)
    , m_altPort(altPort)
    , m_certCache(certCache)
    , m_exclusions(exclusions)
{
    if (m_clientSocket)
        m_clientSocket->setParent(this);
}

bool TlsProxyConnection::matchesExclusion(const QString &hostname) const
{
    for (const QString &pattern : m_exclusions) {
        if (pattern.startsWith("*.")) {
            QString suffix = pattern.mid(1);
            if (hostname.endsWith(suffix, Qt::CaseInsensitive))
                return true;
        } else if (hostname.compare(pattern, Qt::CaseInsensitive) == 0) {
            return true;
        }
    }
    return false;
}

TlsProxyConnection::~TlsProxyConnection()
{
    cleanup();
}

void TlsProxyConnection::start()
{
    if (!m_clientSocket || m_clientSocket->state() != QAbstractSocket::ConnectedState) {
        emit connectionError("", "Client socket not connected");
        emit finished();
        return;
    }

    QString peerAddr = m_clientSocket->peerAddress().toString();
    if (peerAddr.startsWith("::ffff:"))
        peerAddr = peerAddr.mid(7);
    m_originalDstIp = peerAddr;

    QString localAddr = m_clientSocket->localAddress().toString();
    if (localAddr.startsWith("::ffff:"))
        localAddr = localAddr.mid(7);
    m_clientIp = localAddr;
    m_clientPort = m_clientSocket->peerPort();

    connect(m_clientSocket, &QTcpSocket::readyRead,
            this, &TlsProxyConnection::onClientReadable);
    connect(m_clientSocket, &QTcpSocket::disconnected,
            this, &TlsProxyConnection::onClientDisconnected);

    m_state = State::ReadingClientHello;

    m_handshakeTimer = new QTimer(this);
    m_handshakeTimer->setSingleShot(true);
    m_handshakeTimer->setInterval(Limits::Tls::kHandshakeTimeoutMs);
    connect(m_handshakeTimer, &QTimer::timeout, this, [this]() {
        Logger::instance().warn("TLS [" + m_hostname + "]: handshake timeout");
        emit connectionError(m_hostname, "Handshake timeout (30s)");
        cleanup();
    });
    m_handshakeTimer->start();

    if (m_clientSocket->bytesAvailable() > 0)
        onClientReadable();
}

void TlsProxyConnection::onClientReadable()
{
    switch (m_state) {
    case State::ReadingClientHello: {
        m_clientHelloBuffer.append(m_clientSocket->readAll());

        m_hostname = SniExtractor::extractSni(
            m_clientHelloBuffer.constData(), m_clientHelloBuffer.size());

        if (m_hostname.isEmpty()) {
            if (m_clientHelloBuffer.size() > Limits::Tls::kMaxClientHelloSize) {
                emit connectionError("", "No SNI found in ClientHello");
                cleanup();
                return;
            }
            return;
        }

        if (matchesExclusion(m_hostname))
            m_passthroughMode = true;

        m_state = State::ConnectingToServer;
        m_serverSocket = new QTcpSocket(this);
        connect(m_serverSocket, &QTcpSocket::connected,
                this, &TlsProxyConnection::onServerConnected);
        connect(m_serverSocket, &QTcpSocket::readyRead,
                this, &TlsProxyConnection::onServerReadable);
        connect(m_serverSocket, &QTcpSocket::disconnected,
                this, &TlsProxyConnection::onServerDisconnected);
        connect(m_serverSocket, &QAbstractSocket::errorOccurred,
                this, [this](QAbstractSocket::SocketError err) {
                    if (m_state == State::Closed) return;
                    if (err == QAbstractSocket::RemoteHostClosedError
                        && (m_state == State::Relaying || m_state == State::Passthrough)) {
                        cleanup();
                        return;
                    }
                    Logger::instance().error("TLS [" + m_hostname + "]: Server error: " + m_serverSocket->errorString());
                    emit connectionError(m_hostname,
                        "Server error: " + m_serverSocket->errorString());
                    cleanup();
                });

        m_serverSocket->connectToHost(m_originalDstIp, m_altPort);
        break;
    }

    case State::ClientTlsHandshake:
        feedSocketToBio(m_clientSocket, m_clientReadBio);
        driveClientHandshake();
        break;

    case State::Relaying:
        relayClientToServer();
        break;

    case State::Passthrough:
        if (m_serverSocket) {
            QByteArray data = m_clientSocket->readAll();
            if (!data.isEmpty()) m_serverSocket->write(data);
        }
        break;

    default:
        break;
    }
}

void TlsProxyConnection::onServerConnected()
{
    if (m_passthroughMode) {
        m_state = State::Passthrough;
        if (m_handshakeTimer) {
            m_handshakeTimer->stop();
            m_handshakeTimer->deleteLater();
            m_handshakeTimer = nullptr;
        }
        if (!m_clientHelloBuffer.isEmpty()) {
            m_serverSocket->write(m_clientHelloBuffer);
            m_clientHelloBuffer.clear();
        }
        if (m_clientSocket && m_clientSocket->bytesAvailable() > 0) {
            QByteArray data = m_clientSocket->readAll();
            if (!data.isEmpty()) m_serverSocket->write(data);
        }
        return;
    }

    m_state = State::ServerTlsHandshake;

    m_serverSslCtx = SSL_CTX_new(TLS_client_method());
    if (!m_serverSslCtx) {
        Logger::instance().error("TLS [" + m_hostname + "]: Failed to create server SSL_CTX");
        emit connectionError(m_hostname, "Failed to create server SSL_CTX");
        cleanup(); return;
    }

    SSL_CTX_set_verify(m_serverSslCtx, SSL_VERIFY_PEER, nullptr);
#ifdef Q_OS_WIN
    X509_STORE *store = SSL_CTX_get_cert_store(m_serverSslCtx);
    for (const wchar_t *storeName : {L"ROOT", L"CA", L"MY"}) {
        HCERTSTORE hStore = CertOpenSystemStoreW(0, storeName);
        if (!hStore) continue;
        PCCERT_CONTEXT ctx = nullptr;
        while ((ctx = CertEnumCertificatesInStore(hStore, ctx)) != nullptr) {
            const unsigned char *p = ctx->pbCertEncoded;
            X509 *x = d2i_X509(nullptr, &p, ctx->cbCertEncoded);
            if (x) { X509_STORE_add_cert(store, x); X509_free(x); }
        }
        CertCloseStore(hStore, 0);
    }
#else
    SSL_CTX_set_default_verify_paths(m_serverSslCtx);
#endif

    m_serverSsl = SSL_new(m_serverSslCtx);
    if (!m_serverSsl) {
        Logger::instance().error("TLS [" + m_hostname + "]: Failed to create server SSL");
        emit connectionError(m_hostname, "Failed to create server SSL");
        cleanup(); return;
    }

    SSL_set_tlsext_host_name(m_serverSsl, m_hostname.toUtf8().constData());

    SSL_set_hostflags(m_serverSsl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (!SSL_set1_host(m_serverSsl, m_hostname.toUtf8().constData())) {
        Logger::instance().error("TLS [" + m_hostname + "]: Failed to set hostname verification");
        emit connectionError(m_hostname, "Failed to set hostname verification");
        cleanup(); return;
    }

    static const unsigned char alpnProtos[] = {
        2, 'h', '2',
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };
    SSL_set_alpn_protos(m_serverSsl, alpnProtos, sizeof(alpnProtos));

    m_serverReadBio  = BIO_new(BIO_s_mem());
    m_serverWriteBio = BIO_new(BIO_s_mem());
    SSL_set_bio(m_serverSsl, m_serverReadBio, m_serverWriteBio);
    SSL_set_connect_state(m_serverSsl);

    driveServerHandshake();
}

void TlsProxyConnection::onServerReadable()
{
    switch (m_state) {
    case State::ServerTlsHandshake:
        feedSocketToBio(m_serverSocket, m_serverReadBio);
        driveServerHandshake();
        break;

    case State::Relaying:
        relayServerToClient();
        break;

    case State::Passthrough:
        if (m_clientSocket) {
            QByteArray data = m_serverSocket->readAll();
            if (!data.isEmpty()) m_clientSocket->write(data);
        }
        break;

    default:
        break;
    }
}

bool TlsProxyConnection::driveServerHandshake()
{
    int ret = SSL_do_handshake(m_serverSsl);
    flushBioToSocket(m_serverWriteBio, m_serverSocket);

    if (ret == 1) {
        long verifyResult = SSL_get_verify_result(m_serverSsl);
        if (verifyResult != X509_V_OK) {
            QString reason = QString::fromUtf8(X509_verify_cert_error_string(verifyResult));
            Logger::instance().warn("TLS [" + m_hostname + "]: upstream cert: " + reason);
            emit connectionError(m_hostname, "upstream certificate verification failed: " + reason);
            cleanup();
            return false;
        }

        const unsigned char *alpnData = nullptr;
        unsigned int alpnLen = 0;
        SSL_get0_alpn_selected(m_serverSsl, &alpnData, &alpnLen);
        if (alpnData && alpnLen > 0)
            m_negotiatedAlpn = QByteArray(reinterpret_cast<const char *>(alpnData), alpnLen);

        m_state = State::ClientTlsHandshake;

        m_clientSslCtx = m_certCache->getOrCreateCtx(m_hostname);
        if (!m_clientSslCtx) {
            Logger::instance().error("TLS [" + m_hostname + "]: Failed to generate certificate");
            emit connectionError(m_hostname, "Failed to generate certificate");
            cleanup();
            return false;
        }

        SSL_CTX_set_alpn_select_cb(m_clientSslCtx, alpnSelectCallback, nullptr);

        m_clientSsl = SSL_new(m_clientSslCtx);
        if (!m_clientSsl) {
            Logger::instance().error("TLS [" + m_hostname + "]: Failed to create client SSL");
            emit connectionError(m_hostname, "Failed to create client SSL");
            cleanup();
            return false;
        }

        SSL_set_ex_data(m_clientSsl, s_alpnExIdx, this);

        m_clientReadBio  = BIO_new(BIO_s_mem());
        m_clientWriteBio = BIO_new(BIO_s_mem());
        SSL_set_bio(m_clientSsl, m_clientReadBio, m_clientWriteBio);
        SSL_set_accept_state(m_clientSsl);

        if (!m_clientHelloBuffer.isEmpty()) {
            BIO_write(m_clientReadBio,
                      m_clientHelloBuffer.constData(),
                      m_clientHelloBuffer.size());
            m_clientHelloBuffer.clear();
        }

        return driveClientHandshake();
    }

    int err = SSL_get_error(m_serverSsl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return true;

    char errBuf[256];
    ERR_error_string_n(ERR_get_error(), errBuf, sizeof(errBuf));
    QString msg = QString("Server TLS handshake failed: %1").arg(QString::fromUtf8(errBuf));
    Logger::instance().error("TLS [" + m_hostname + "]: " + msg);
    emit connectionError(m_hostname, msg);
    cleanup();
    return false;
}

bool TlsProxyConnection::driveClientHandshake()
{
    int ret = SSL_do_handshake(m_clientSsl);
    flushBioToSocket(m_clientWriteBio, m_clientSocket);

    if (ret == 1) {
        m_state = State::Relaying;
        if (m_handshakeTimer) {
            m_handshakeTimer->stop();
            m_handshakeTimer->deleteLater();
            m_handshakeTimer = nullptr;
        }
        emit connectionEstablished(m_hostname);

        QTimer::singleShot(0, this, [this]() {
            if (m_state != State::Relaying) return;
            relayClientToServer();
            relayServerToClient();
        });
        return true;
    }

    int err = SSL_get_error(m_clientSsl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return true;

    char errBuf[256];
    ERR_error_string_n(ERR_get_error(), errBuf, sizeof(errBuf));
    QString msg = QString("Client TLS handshake failed: %1").arg(QString::fromUtf8(errBuf));
    Logger::instance().error("TLS [" + m_hostname + "]: " + msg
        + " — client may not trust the StrikeWire CA certificate");
    emit connectionError(m_hostname, msg);
    cleanup();
    return false;
}

void TlsProxyConnection::relayClientToServer()
{
    if (m_state == State::Closed || !m_clientSocket || !m_clientSsl || !m_serverSsl)
        return;

    feedSocketToBio(m_clientSocket, m_clientReadBio);

    char buf[Limits::Tls::kRelayBufferSize];
    QByteArray accumulated;

    while (true) {
        int n = SSL_read(m_clientSsl, buf, sizeof(buf));
        if (n <= 0) {
            int err = SSL_get_error(m_clientSsl, n);
            if (err == SSL_ERROR_ZERO_RETURN) {
                cleanup();
                return;
            }
            break;
        }

        if (m_interceptMode) {
            accumulated.append(buf, n);
        } else {
            QByteArray plaintext(buf, n);
            emit decryptedData(plaintext, m_hostname, true,
                               m_clientIp, m_clientPort,
                               m_originalDstIp, m_originalDstPort, m_connId);

            int w = SSL_write(m_serverSsl, buf, n);
            if (w <= 0) {
                emit connectionError(m_hostname, "SSL_write to server failed");
                cleanup();
                return;
            }
            flushBioToSocket(m_serverWriteBio, m_serverSocket);
        }
    }

    if (m_interceptMode && !accumulated.isEmpty()) {
        emit decryptedData(accumulated, m_hostname, true,
                           m_clientIp, m_clientPort,
                           m_originalDstIp, m_originalDstPort, m_connId);
        int eid = m_nextEntryId++;
        m_pendingQueue.enqueue({accumulated, true, eid});
        emit dataIntercepted(m_connId, accumulated, true, m_hostname, eid);
    }
}

void TlsProxyConnection::relayServerToClient()
{
    if (m_state == State::Closed || !m_serverSocket || !m_serverSsl || !m_clientSsl)
        return;

    feedSocketToBio(m_serverSocket, m_serverReadBio);

    char buf[Limits::Tls::kRelayBufferSize];
    QByteArray accumulated;

    while (true) {
        int n = SSL_read(m_serverSsl, buf, sizeof(buf));
        if (n <= 0) {
            int err = SSL_get_error(m_serverSsl, n);
            if (err == SSL_ERROR_ZERO_RETURN) {
                cleanup();
                return;
            }
            break;
        }

        if (m_interceptMode) {
            accumulated.append(buf, n);
        } else {
            QByteArray plaintext(buf, n);
            emit decryptedData(plaintext, m_hostname, false,
                               m_clientIp, m_clientPort,
                               m_originalDstIp, m_originalDstPort, m_connId);

            int w = SSL_write(m_clientSsl, buf, n);
            if (w <= 0) {
                emit connectionError(m_hostname, "SSL_write to client failed");
                cleanup();
                return;
            }
            flushBioToSocket(m_clientWriteBio, m_clientSocket);
        }
    }

    if (m_interceptMode && !accumulated.isEmpty()) {
        emit decryptedData(accumulated, m_hostname, false,
                           m_clientIp, m_clientPort,
                           m_originalDstIp, m_originalDstPort, m_connId);
        int eid = m_nextEntryId++;
        m_pendingQueue.enqueue({accumulated, false, eid});
        emit dataIntercepted(m_connId, accumulated, false, m_hostname, eid);
    }
}

void TlsProxyConnection::forwardEntry(const InterceptEntry &entry)
{
    if (m_state == State::Closed || !m_serverSsl || !m_clientSsl)
        return;

    int w;
    if (entry.fromClient) {
        w = SSL_write(m_serverSsl, entry.data.constData(), entry.data.size());
        flushBioToSocket(m_serverWriteBio, m_serverSocket);
    } else {
        w = SSL_write(m_clientSsl, entry.data.constData(), entry.data.size());
        flushBioToSocket(m_clientWriteBio, m_clientSocket);
    }
    if (w <= 0) {
        emit connectionError(m_hostname, "SSL_write failed forwarding intercepted data");
        cleanup();
        return;
    }

    if (m_clientSocket && m_clientSocket->bytesAvailable() > 0)
        relayClientToServer();
    if (m_serverSocket && m_serverSocket->bytesAvailable() > 0)
        relayServerToClient();
}

void TlsProxyConnection::forwardPendingEntry(int entryId)
{
    for (int i = 0; i < m_pendingQueue.size(); ++i) {
        if (m_pendingQueue[i].entryId == entryId) {
            InterceptEntry entry = m_pendingQueue[i];
            m_pendingQueue.removeAt(i);
            forwardEntry(entry);
            return;
        }
    }
}

void TlsProxyConnection::dropPendingEntry(int entryId)
{
    for (int i = 0; i < m_pendingQueue.size(); ++i) {
        if (m_pendingQueue[i].entryId == entryId) {
            m_pendingQueue.removeAt(i);
            return;
        }
    }
}

void TlsProxyConnection::editForwardPendingEntry(int entryId, const QByteArray &modified)
{
    for (int i = 0; i < m_pendingQueue.size(); ++i) {
        if (m_pendingQueue[i].entryId == entryId) {
            InterceptEntry entry = m_pendingQueue[i];
            entry.data = modified;
            m_pendingQueue.removeAt(i);
            forwardEntry(entry);
            return;
        }
    }
}

void TlsProxyConnection::flushBioToSocket(BIO *writeBio, QTcpSocket *socket)
{
    if (!writeBio || !socket) return;

    char buf[Limits::Tls::kRelayBufferSize];
    int pending;
    while ((pending = BIO_ctrl_pending(writeBio)) > 0) {
        int n = BIO_read(writeBio, buf, (std::min)(pending, static_cast<int>(sizeof(buf))));
        if (n > 0)
            socket->write(buf, n);
    }
    socket->flush();
}

void TlsProxyConnection::feedSocketToBio(QTcpSocket *socket, BIO *readBio)
{
    if (!socket || !readBio) return;

    QByteArray data = socket->readAll();
    if (!data.isEmpty())
        BIO_write(readBio, data.constData(), data.size());
}

void TlsProxyConnection::onClientDisconnected()
{
    cleanup();
}

void TlsProxyConnection::onServerDisconnected()
{
    cleanup();
}

void TlsProxyConnection::cleanup()
{
    if (m_state == State::Closed) return;

    bool handshakeCompleted = (m_state == State::Relaying);
    m_state = State::Closed;

    if (m_handshakeTimer) {
        m_handshakeTimer->stop();
        m_handshakeTimer = nullptr;
    }

    if (m_clientSsl) {
        if (handshakeCompleted) SSL_shutdown(m_clientSsl);
        SSL_free(m_clientSsl);
        m_clientSsl = nullptr;
    }
    if (m_serverSsl) {
        if (handshakeCompleted) SSL_shutdown(m_serverSsl);
        SSL_free(m_serverSsl);
        m_serverSsl = nullptr;
    }
    if (m_serverSslCtx) { SSL_CTX_free(m_serverSslCtx); m_serverSslCtx = nullptr; }

    if (m_clientSocket) { m_clientSocket->disconnect(this); m_clientSocket->disconnectFromHost(); }
    if (m_serverSocket) { m_serverSocket->disconnect(this); m_serverSocket->disconnectFromHost(); }

    QTimer::singleShot(0, this, [this]() { emit finished(); });
}
