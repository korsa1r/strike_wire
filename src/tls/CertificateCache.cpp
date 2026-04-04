#include "CertificateCache.h"
#include "utils/Limits.h"

#include <QHostAddress>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/bio.h>

CertificateCache::CertificateCache(CertificateAuthority *ca, QObject *parent)
    : QObject(parent), m_ca(ca)
{
}

CertificateCache::~CertificateCache()
{
    clear();
}

SSL_CTX *CertificateCache::getOrCreateCtx(const QString &hostname)
{
    QMutexLocker locker(&m_mutex);

    auto it = m_cache.find(hostname);
    if (it != m_cache.end()) {
        m_lruOrder.erase(it->lruIt);
        m_lruOrder.push_front(hostname);
        it->lruIt = m_lruOrder.begin();
        return it->ctx;
    }

    SSL_CTX *ctx = generateForDomain(hostname);
    if (!ctx) return nullptr;

    if (m_cache.size() >= MAX_CACHE_SIZE)
        evictLru();

    m_lruOrder.push_front(hostname);

    CacheEntry entry;
    entry.ctx = ctx;
    entry.lruIt = m_lruOrder.begin();
    m_cache.insert(hostname, entry);

    emit certGenerated(hostname);
    return ctx;
}

void CertificateCache::clear()
{
    QMutexLocker locker(&m_mutex);
    for (auto &entry : m_cache) {
        if (entry.ctx) SSL_CTX_free(entry.ctx);
    }
    m_cache.clear();
    m_lruOrder.clear();
}

int CertificateCache::size() const
{
    QMutexLocker locker(&m_mutex);
    return m_cache.size();
}

SSL_CTX *CertificateCache::generateForDomain(const QString &hostname)
{
    if (!m_ca || !m_ca->isInitialized()) {
        emit certError(hostname, "CA not initialized");
        return nullptr;
    }

    EVPKeyPtr domainKey;
    EVP_PKEY *rawKey = nullptr;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (kctx) {
        if (EVP_PKEY_keygen_init(kctx) > 0
            && EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, Limits::Tls::kRsaKeyBits) > 0
            && EVP_PKEY_keygen(kctx, &rawKey) > 0) {
            domainKey.reset(rawKey);
        }
        EVP_PKEY_CTX_free(kctx);
    }
    if (!domainKey) {
        emit certError(hostname, "Failed to generate domain key");
        return nullptr;
    }

    X509 *cert = X509_new();
    if (!cert) return nullptr;

    X509_set_version(cert, 2);

    unsigned char serial[16];
    RAND_bytes(serial, sizeof(serial));
    serial[0] &= 0x7F;
    BIGNUM *bn = BN_bin2bn(serial, sizeof(serial), nullptr);
    BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(cert));
    BN_free(bn);

    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), Limits::Tls::kDomainCertValiditySeconds);

    X509_NAME *subj = X509_get_subject_name(cert);
    QByteArray hostUtf8 = hostname.toUtf8();
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>(hostUtf8.constData()),
                               -1, -1, 0);

    X509_set_issuer_name(cert, X509_get_subject_name(m_ca->caCert()));

    X509_set_pubkey(cert, domainKey.get());

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, m_ca->caCert(), cert, nullptr, nullptr, 0);

    auto addExt = [&](int nid, const char *value) {
        X509_EXTENSION *ext = X509V3_EXT_nconf_nid(nullptr, &v3ctx, nid, value);
        if (ext) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };

    addExt(NID_basic_constraints, "CA:FALSE");
    addExt(NID_key_usage, "digitalSignature,keyEncipherment");
    addExt(NID_ext_key_usage, "serverAuth");

    QByteArray sanValue;
    QHostAddress ipCheck;
    if (ipCheck.setAddress(hostname)) {
        sanValue = "IP:" + hostUtf8;
    } else {
        sanValue = "DNS:" + hostUtf8;
        int dotCount = hostname.count('.');
        if (dotCount >= 2 && !hostname.startsWith("*.")) {
            int firstDot = hostname.indexOf('.');
            if (firstDot > 0) {
                sanValue += ",DNS:*" + hostUtf8.mid(firstDot);
            }
        }
    }
    addExt(NID_subject_alt_name, sanValue.constData());

    if (!X509_sign(cert, m_ca->caKey(), EVP_sha256())) {
        emit certError(hostname, "Failed to sign domain cert");
        X509_free(cert);
        return nullptr;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        X509_free(cert);
        return nullptr;
    }

    if (SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, domainKey.get()) != 1) {
        emit certError(hostname, "Failed to configure SSL_CTX");
        SSL_CTX_free(ctx);
        X509_free(cert);
        return nullptr;
    }

    X509 *caCopy = X509_dup(m_ca->caCert());
    if (!caCopy) {
        SSL_CTX_free(ctx);
        X509_free(cert);
        return nullptr;
    }
    if (SSL_CTX_add_extra_chain_cert(ctx, caCopy) != 1) {
        X509_free(caCopy);
        SSL_CTX_free(ctx);
        X509_free(cert);
        return nullptr;
    }

    X509_free(cert);
    return ctx;
}

void CertificateCache::evictLru()
{
    if (m_lruOrder.empty()) return;

    QString oldest = m_lruOrder.back();
    m_lruOrder.pop_back();

    auto it = m_cache.find(oldest);
    if (it != m_cache.end()) {
        if (it->ctx) SSL_CTX_free(it->ctx);
        m_cache.erase(it);
    }
}
