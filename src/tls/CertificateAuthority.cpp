#include "CertificateAuthority.h"
#include "log/Logger.h"
#include "utils/Limits.h"

#include <QDir>
#include <QFile>
#include <QSysInfo>
#include <QStandardPaths>

#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/sha.h>

#ifdef Q_OS_WIN
#  include <windows.h>
#  include <wincrypt.h>
#endif

static QString opensslError()
{
    unsigned long e = ERR_get_error();
    if (!e) return QStringLiteral("Unknown OpenSSL error");
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return QString::fromUtf8(buf);
}

#ifdef Q_OS_WIN
static QByteArray dpapiEncrypt(const QByteArray &plaintext)
{
    DATA_BLOB in, out;
    in.pbData = const_cast<BYTE *>(reinterpret_cast<const BYTE *>(plaintext.constData()));
    in.cbData = static_cast<DWORD>(plaintext.size());
    if (!CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out))
        return {};
    QByteArray result(reinterpret_cast<const char *>(out.pbData), static_cast<int>(out.cbData));
    LocalFree(out.pbData);
    return result;
}

static QByteArray dpapiDecrypt(const QByteArray &ciphertext)
{
    DATA_BLOB in, out;
    in.pbData = const_cast<BYTE *>(reinterpret_cast<const BYTE *>(ciphertext.constData()));
    in.cbData = static_cast<DWORD>(ciphertext.size());
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out))
        return {};
    QByteArray result(reinterpret_cast<const char *>(out.pbData), static_cast<int>(out.cbData));
    LocalFree(out.pbData);
    return result;
}
#endif

#ifndef Q_OS_WIN
static QByteArray deriveMachinePassphrase()
{
    QByteArray seed = QSysInfo::machineUniqueId();
    if (seed.isEmpty())
        seed = QSysInfo::machineHostName().toUtf8();
    seed.append("StrikeWireCA");
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(seed.constData()),
           seed.size(), hash);
    return QByteArray(reinterpret_cast<const char *>(hash), SHA256_DIGEST_LENGTH);
}
#endif

CertificateAuthority::CertificateAuthority(QObject *parent)
    : QObject(parent)
{
}

CertificateAuthority::~CertificateAuthority() = default;

QString CertificateAuthority::caDir() const
{
    QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return appData + "/certs";
}

QString CertificateAuthority::certPath() const { return caDir() + "/ca.crt"; }
QString CertificateAuthority::keyPath()  const { return caDir() + "/ca.key"; }

bool CertificateAuthority::initialize()
{
    QDir dir(caDir());
    if (!dir.exists())
        dir.mkpath(".");

    if (QFile::exists(certPath()) && QFile::exists(keyPath())) {
        if (loadCa())
            return true;
    }

    if (!generateCa()) return false;
    if (!saveCa())     return false;
    return true;
}

bool CertificateAuthority::generateCa()
{
    EVP_PKEY *rawKey = nullptr;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!kctx) { m_error = opensslError(); Logger::instance().error("CA: " + m_error); return false; }

    bool ok = EVP_PKEY_keygen_init(kctx) > 0
           && EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, Limits::Tls::kRsaKeyBits) > 0
           && EVP_PKEY_keygen(kctx, &rawKey) > 0;
    EVP_PKEY_CTX_free(kctx);

    if (!ok || !rawKey) {
        m_error = "Failed to generate RSA key: " + opensslError();
        Logger::instance().error("CA: " + m_error);
        EVP_PKEY_free(rawKey);
        return false;
    }
    m_caKey.reset(rawKey);

    X509 *rawCert = X509_new();
    if (!rawCert) { m_error = opensslError(); Logger::instance().error("CA: " + m_error); return false; }
    m_caCert.reset(rawCert);

    X509_set_version(rawCert, 2);

    unsigned char serial[16];
    RAND_bytes(serial, sizeof(serial));
    serial[0] &= 0x7F;
    BIGNUM *bn = BN_bin2bn(serial, sizeof(serial), nullptr);
    BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(rawCert));
    BN_free(bn);

    X509_gmtime_adj(X509_getm_notBefore(rawCert), 0);
    X509_gmtime_adj(X509_getm_notAfter(rawCert), Limits::Tls::kCaValiditySeconds);

    X509_NAME *name = X509_get_subject_name(rawCert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>("StrikeWire CA"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>("StrikeWire"), -1, -1, 0);
    X509_set_issuer_name(rawCert, name);

    X509_set_pubkey(rawCert, rawKey);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, rawCert, rawCert, nullptr, nullptr, 0);

    auto addExt = [&](int nid, const char *value) {
        X509_EXTENSION *ext = X509V3_EXT_nconf_nid(nullptr, &v3ctx, nid, value);
        if (ext) {
            X509_add_ext(rawCert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };

    addExt(NID_basic_constraints, "critical,CA:TRUE");
    addExt(NID_key_usage, "critical,keyCertSign,cRLSign");
    addExt(NID_subject_key_identifier, "hash");

    if (!X509_sign(rawCert, rawKey, EVP_sha256())) {
        m_error = "Failed to sign CA cert: " + opensslError();
        Logger::instance().error("CA: " + m_error);
        return false;
    }

    return true;
}

bool CertificateAuthority::loadCa()
{
    QFile keyFile(keyPath());
    if (!keyFile.open(QIODevice::ReadOnly)) {
        m_error = "Cannot open CA key file";
        Logger::instance().error("CA: " + m_error);
        return false;
    }
    QByteArray keyData = keyFile.readAll();
    keyFile.close();

    bool needsResave = false;
#ifdef Q_OS_WIN
    if (keyData.startsWith("-----BEGIN")) {
        needsResave = true;
    } else {
        QByteArray decrypted = dpapiDecrypt(keyData);
        if (decrypted.isEmpty()) {
            m_error = "Failed to decrypt CA key (DPAPI)";
            Logger::instance().error("CA: " + m_error);
            return false;
        }
        keyData = decrypted;
    }
#else
    if (keyData.startsWith("-----BEGIN") && !keyData.contains("ENCRYPTED")) {
        needsResave = true;
    }
#endif

    BIO *bio = BIO_new_mem_buf(keyData.constData(), keyData.size());
    if (!bio) { m_error = "BIO allocation failed"; Logger::instance().error("CA: " + m_error); return false; }
#ifndef Q_OS_WIN
    QByteArray passphrase = deriveMachinePassphrase();
    EVP_PKEY *rawKey = PEM_read_bio_PrivateKey(bio, nullptr,
        [](char *buf, int size, int, void *u) -> int {
            auto *pp = static_cast<QByteArray *>(u);
            int len = qMin(size, static_cast<int>(pp->size()));
            memcpy(buf, pp->constData(), len);
            return len;
        }, &passphrase);
#else
    EVP_PKEY *rawKey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
#endif
    BIO_free(bio);
    if (!rawKey) { m_error = "Failed to read CA key: " + opensslError(); Logger::instance().error("CA: " + m_error); return false; }
    m_caKey.reset(rawKey);

    FILE *cf = fopen(certPath().toUtf8().constData(), "rb");
    if (!cf) { m_error = "Cannot open CA cert file"; Logger::instance().error("CA: " + m_error); return false; }
    X509 *rawCert = PEM_read_X509(cf, nullptr, nullptr, nullptr);
    fclose(cf);
    if (!rawCert) { m_error = "Failed to read CA cert: " + opensslError(); Logger::instance().error("CA: " + m_error); return false; }
    m_caCert.reset(rawCert);

    if (X509_check_private_key(m_caCert.get(), m_caKey.get()) != 1) {
        m_error = QStringLiteral("CA certificate and private key do not match");
        Logger::instance().warn("CA: " + m_error + " — will regenerate");
        m_caCert.reset();
        m_caKey.reset();
        return false;
    }

    if (needsResave) {
        Logger::instance().info("CA: Migrating key to encrypted storage");
        saveCa();
    }

    return true;
}

bool CertificateAuthority::saveCa() const
{
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return false;
    if (PEM_write_bio_PrivateKey(bio, m_caKey.get(), nullptr, nullptr, 0, nullptr, nullptr) <= 0) {
        BIO_free(bio);
        return false;
    }
    char *pemData = nullptr;
    long pemLen = BIO_get_mem_data(bio, &pemData);
    QByteArray keyPem(pemData, static_cast<int>(pemLen));
    BIO_free(bio);

#ifdef Q_OS_WIN
    QByteArray keyBlob = dpapiEncrypt(keyPem);
    if (keyBlob.isEmpty()) {
        Logger::instance().error("CA: DPAPI encryption failed — refusing to store unencrypted key");
        return false;
    }
#else
    QByteArray passphrase = deriveMachinePassphrase();
    BIO *encBio = BIO_new(BIO_s_mem());
    if (!encBio) return false;
    if (PEM_write_bio_PrivateKey(encBio, m_caKey.get(), EVP_aes_256_cbc(),
            reinterpret_cast<const unsigned char *>(passphrase.constData()),
            passphrase.size(), nullptr, nullptr) <= 0) {
        BIO_free(encBio);
        Logger::instance().error("CA: PEM encryption failed");
        return false;
    }
    char *encData = nullptr;
    long encLen = BIO_get_mem_data(encBio, &encData);
    QByteArray keyBlob(encData, static_cast<int>(encLen));
    BIO_free(encBio);
#endif

    QFile keyFile(keyPath());
    if (!keyFile.open(QIODevice::WriteOnly)) return false;
    keyFile.write(keyBlob);
    keyFile.close();

    FILE *cf = fopen(certPath().toUtf8().constData(), "wb");
    if (!cf) return false;
    bool ok = PEM_write_X509(cf, m_caCert.get()) > 0;
    fclose(cf);
    return ok;
}

bool CertificateAuthority::exportCert(const QString &path) const
{
    if (!m_caCert) return false;
    FILE *f = fopen(path.toUtf8().constData(), "wb");
    if (!f) return false;
    bool ok = PEM_write_X509(f, m_caCert.get()) > 0;
    fclose(f);
    return ok;
}

QString CertificateAuthority::fingerprint() const
{
    if (!m_caCert) return {};

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    if (!X509_digest(m_caCert.get(), EVP_sha256(), md, &mdLen))
        return {};

    QString result;
    for (unsigned int i = 0; i < mdLen; ++i) {
        if (i > 0) result += ':';
        result += QString::asprintf("%02X", md[i]);
    }
    return result;
}

QByteArray CertificateAuthority::certToDer() const
{
    if (!m_caCert) return {};

    unsigned char *buf = nullptr;
    int len = i2d_X509(m_caCert.get(), &buf);
    if (len <= 0 || !buf) return {};

    QByteArray der(reinterpret_cast<char *>(buf), len);
    OPENSSL_free(buf);
    return der;
}

#ifdef Q_OS_WIN

bool CertificateAuthority::isInstalledInWindows() const
{
    if (!m_caCert) return false;

    QByteArray der = certToDer();
    if (der.isEmpty()) return false;

    HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
    if (!store) return false;

    CRYPT_HASH_BLOB hashBlob;
    unsigned char sha1[20];
    unsigned int sha1Len = sizeof(sha1);
    X509_digest(m_caCert.get(), EVP_sha1(), sha1, &sha1Len);

    hashBlob.cbData = sha1Len;
    hashBlob.pbData = sha1;

    PCCERT_CONTEXT found = CertFindCertificateInStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0, CERT_FIND_HASH, &hashBlob, nullptr);

    bool installed = (found != nullptr);
    if (found) CertFreeCertificateContext(found);
    CertCloseStore(store, 0);
    return installed;
}

bool CertificateAuthority::installToWindows()
{
    if (!m_caCert) {
        m_error = "CA not initialized";
        Logger::instance().error("CA install: " + m_error);
        return false;
    }

    QByteArray der = certToDer();
    if (der.isEmpty()) {
        m_error = "Failed to encode CA cert";
        Logger::instance().error("CA install: " + m_error);
        return false;
    }

    HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
    if (!store) {
        m_error = "Cannot open Windows ROOT certificate store (need admin)";
        Logger::instance().error("CA install: " + m_error);
        return false;
    }

    BOOL ok = CertAddEncodedCertificateToStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        reinterpret_cast<const BYTE *>(der.constData()), der.size(),
        CERT_STORE_ADD_REPLACE_EXISTING, nullptr);

    CertCloseStore(store, 0);

    if (!ok) {
        m_error = "Failed to add certificate to store (user may have declined)";
        Logger::instance().error("CA install: " + m_error);
        return false;
    }

    HKEY firefoxKey = nullptr;
    LONG regResult = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates",
        0, nullptr, 0, KEY_WRITE, nullptr, &firefoxKey, nullptr);
    if (regResult == ERROR_SUCCESS) {
        DWORD value = 1;
        RegSetValueExW(firefoxKey, L"ImportEnterpriseRoots", 0,
            REG_DWORD, reinterpret_cast<const BYTE *>(&value), sizeof(value));
        RegCloseKey(firefoxKey);
    }

    return true;
}

bool CertificateAuthority::removeFromWindows()
{
    if (!m_caCert) return false;

    HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
    if (!store) {
        m_error = "Cannot open Windows ROOT certificate store";
        Logger::instance().error("CA remove: " + m_error);
        return false;
    }

    unsigned char sha1[20];
    unsigned int sha1Len = sizeof(sha1);
    X509_digest(m_caCert.get(), EVP_sha1(), sha1, &sha1Len);

    CRYPT_HASH_BLOB hashBlob;
    hashBlob.cbData = sha1Len;
    hashBlob.pbData = sha1;

    PCCERT_CONTEXT found = CertFindCertificateInStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0, CERT_FIND_HASH, &hashBlob, nullptr);

    bool removed = false;
    if (found) {
        removed = CertDeleteCertificateFromStore(found) != 0;
    }

    CertCloseStore(store, 0);

    if (!removed) {
        m_error = "Certificate not found in store or deletion failed";
        Logger::instance().error("CA remove: " + m_error);
    }

    return removed;
}

#else
bool CertificateAuthority::isInstalledInWindows() const { return false; }
bool CertificateAuthority::installToWindows() { m_error = "Not supported"; return false; }
bool CertificateAuthority::removeFromWindows() { m_error = "Not supported"; return false; }
#endif
