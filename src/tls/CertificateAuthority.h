#pragma once

#include <QObject>
#include <QString>
#include <memory>

#include <openssl/x509.h>
#include <openssl/evp.h>

struct X509Deleter   { void operator()(X509 *p)      const { X509_free(p); } };
struct EVPKeyDeleter { void operator()(EVP_PKEY *p)  const { EVP_PKEY_free(p); } };

using X509Ptr   = std::unique_ptr<X509, X509Deleter>;
using EVPKeyPtr = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;

class CertificateAuthority : public QObject {
    Q_OBJECT
public:
    explicit CertificateAuthority(QObject *parent = nullptr);
    ~CertificateAuthority() override;

    bool initialize();

    bool isInitialized() const { return m_caCert && m_caKey; }

    bool isInstalledInWindows() const;
    bool installToWindows();
    bool removeFromWindows();

    bool exportCert(const QString &path) const;

    QString fingerprint() const;

    X509     *caCert() const { return m_caCert.get(); }
    EVP_PKEY *caKey()  const { return m_caKey.get(); }

    QString errorString() const { return m_error; }

signals:
    void error(const QString &msg);

private:
    bool generateCa();
    bool loadCa();
    bool saveCa() const;
    QString caDir() const;
    QString certPath() const;
    QString keyPath() const;

    QByteArray certToDer() const;

    X509Ptr   m_caCert;
    EVPKeyPtr m_caKey;
    QString   m_error;
};
