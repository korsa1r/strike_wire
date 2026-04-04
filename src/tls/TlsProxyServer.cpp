#include "TlsProxyServer.h"
#include "TlsProxyConnection.h"
#include "TlsRedirector.h"
#include "CertificateCache.h"

#include <QHostAddress>
#include <QMutexLocker>

TlsProxyServer::TlsProxyServer(CertificateCache *certCache,
                                 QObject *parent)
    : QObject(parent)
    , m_certCache(certCache)
{
}

TlsProxyServer::~TlsProxyServer()
{
    stop();
}

bool TlsProxyServer::start()
{
    m_server = new QTcpServer(this);
    connect(m_server, &QTcpServer::newConnection,
            this, &TlsProxyServer::onNewConnection);

    if (!m_server->listen(QHostAddress::Any, 0)) {
        emit connectionError("", "Failed to start TLS proxy: " + m_server->errorString());
        return false;
    }
    return true;
}

void TlsProxyServer::stop()
{
    if (m_server) {
        m_server->close();
    }

    {
        QMutexLocker lock(&m_connectionsMutex);
        for (auto *conn : m_connections)
            conn->deleteLater();
        m_connections.clear();
    }
    emit connectionCountChanged(0);
}

uint16_t TlsProxyServer::listenPort() const
{
    if (!m_server) return 0;
    return m_server->serverPort();
}

void TlsProxyServer::onNewConnection()
{
    while (m_server->hasPendingConnections()) {
        QTcpSocket *socket = m_server->nextPendingConnection();
        if (!socket) continue;

        uint16_t origPort = 443;
        uint16_t altPort = m_altPort;
        if (m_redirector) {
            uint16_t clientSrcPort = socket->peerPort();
            origPort = m_redirector->originalPortForClient(clientSrcPort);
            altPort = m_redirector->altPortForOriginal(origPort);
        }

        auto *conn = new TlsProxyConnection(
            socket, m_certCache, altPort, m_nextConnId++,
            m_interceptMode.load(), origPort, m_exclusions, this);

        {
            QMutexLocker lock(&m_connectionsMutex);
            if (m_connections.size() >= kMaxConnections) {
                delete conn;
                socket->disconnectFromHost();
                socket->deleteLater();
                continue;
            }
            m_connections.insert(conn);
        }

        connect(conn, &TlsProxyConnection::decryptedData,
                this, &TlsProxyServer::decryptedData);
        connect(conn, &TlsProxyConnection::connectionError,
                this, &TlsProxyServer::connectionError);
        connect(conn, &TlsProxyConnection::connectionEstablished,
                this, &TlsProxyServer::connectionEstablished);
        connect(conn, &TlsProxyConnection::dataIntercepted,
                this, &TlsProxyServer::dataIntercepted);
        connect(conn, &TlsProxyConnection::finished,
                this, &TlsProxyServer::onConnectionFinished);

        conn->start();
        emit connectionMapped(conn->clientPort(), conn->connectionId());
        {
            QMutexLocker lock(&m_connectionsMutex);
            emit connectionCountChanged(m_connections.size());
        }
    }
}

void TlsProxyServer::onConnectionFinished()
{
    auto *conn = qobject_cast<TlsProxyConnection *>(sender());
    if (conn) {
        emit connectionUnmapped(conn->clientPort());
        if (m_redirector)
            m_redirector->removePortMapping(conn->clientPort());
        emit connectionClosed(conn->hostname());
        int remaining;
        {
            QMutexLocker lock(&m_connectionsMutex);
            m_connections.remove(conn);
            remaining = m_connections.size();
        }
        conn->deleteLater();
        emit connectionCountChanged(remaining);
    }
}

void TlsProxyServer::forwardInterceptedData(int connectionId, int entryId)
{
    QMutexLocker lock(&m_connectionsMutex);
    for (auto *conn : m_connections) {
        if (conn->connectionId() == connectionId) {
            conn->forwardPendingEntry(entryId);
            return;
        }
    }
}

void TlsProxyServer::dropInterceptedData(int connectionId, int entryId)
{
    QMutexLocker lock(&m_connectionsMutex);
    for (auto *conn : m_connections) {
        if (conn->connectionId() == connectionId) {
            conn->dropPendingEntry(entryId);
            return;
        }
    }
}

void TlsProxyServer::editForwardInterceptedData(int connectionId, int entryId, const QByteArray &modified)
{
    QMutexLocker lock(&m_connectionsMutex);
    for (auto *conn : m_connections) {
        if (conn->connectionId() == connectionId) {
            conn->editForwardPendingEntry(entryId, modified);
            return;
        }
    }
}
