#pragma once

#include <QObject>
#include <QMutex>
#include <QHash>
#include <QString>
#include <memory>
#include <list>

#include <openssl/ssl.h>
#include "CertificateAuthority.h"
#include "utils/Limits.h"

class CertificateCache : public QObject {
    Q_OBJECT
public:
    explicit CertificateCache(CertificateAuthority *ca, QObject *parent = nullptr);
    ~CertificateCache() override;

    SSL_CTX *getOrCreateCtx(const QString &hostname);

    void clear();
    int size() const;

    static constexpr int MAX_CACHE_SIZE = Limits::Tls::kMaxCertCache;

signals:
    void certGenerated(const QString &hostname);
    void certError(const QString &hostname, const QString &error);

private:
    struct CacheEntry {
        SSL_CTX *ctx = nullptr;
        std::list<QString>::iterator lruIt;
    };

    SSL_CTX *generateForDomain(const QString &hostname);
    void evictLru();

    CertificateAuthority *m_ca;

    mutable QMutex m_mutex;
    QHash<QString, CacheEntry> m_cache;
    std::list<QString> m_lruOrder;
};
