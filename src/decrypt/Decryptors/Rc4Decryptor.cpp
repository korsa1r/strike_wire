#include "Rc4Decryptor.h"
#include "log/Logger.h"
#include <openssl/evp.h>

Rc4Decryptor::Rc4Decryptor() {
    m_ctx = EVP_CIPHER_CTX_new();
    if (!m_ctx)
        Logger::instance().error("Rc4Decryptor: EVP_CIPHER_CTX_new() failed");
}

Rc4Decryptor::~Rc4Decryptor() {
    if (m_ctx) EVP_CIPHER_CTX_free(m_ctx);
}

bool Rc4Decryptor::decrypt(const QByteArray &key, const QByteArray &,
                            const QByteArray &ciphertext, const QByteArray &,
                            QByteArray &plaintext) {
    Logger::instance().warn("RC4 cipher in use - cryptographically broken, decryption may be unreliable");
    QMutexLocker locker(&m_mutex);
    if (!m_ctx) return false;

    EVP_CIPHER_CTX_reset(m_ctx);
    if (EVP_DecryptInit_ex(m_ctx, EVP_rc4(), nullptr,
                           reinterpret_cast<const uint8_t *>(key.constData()),
                           nullptr) != 1) return false;

    plaintext.resize(ciphertext.size());
    int outLen = 0;
    if (EVP_DecryptUpdate(m_ctx, reinterpret_cast<uint8_t *>(plaintext.data()), &outLen,
                          reinterpret_cast<const uint8_t *>(ciphertext.constData()),
                          ciphertext.size()) != 1) {
        plaintext.clear();
        return false;
    }
    int totalLen = outLen;

    int finalLen = 0;
    if (EVP_DecryptFinal_ex(m_ctx, reinterpret_cast<uint8_t *>(plaintext.data()) + totalLen,
                            &finalLen) != 1) {
        plaintext.clear();
        return false;
    }
    totalLen += finalLen;
    plaintext.resize(totalLen);
    return true;
}

bool Rc4Decryptor::initStream(const QByteArray &key) {
    QMutexLocker locker(&m_mutex);
    if (!m_ctx) return false;
    EVP_CIPHER_CTX_reset(m_ctx);
    m_streamInitialized = EVP_DecryptInit_ex(m_ctx, EVP_rc4(), nullptr,
                                              reinterpret_cast<const uint8_t *>(key.constData()),
                                              nullptr) == 1;
    return m_streamInitialized;
}

bool Rc4Decryptor::decryptStream(const QByteArray &ciphertext, QByteArray &plaintext) {
    Logger::instance().warn("RC4 stream cipher in use - cryptographically broken");
    QMutexLocker locker(&m_mutex);
    if (!m_ctx || !m_streamInitialized) return false;
    plaintext.resize(ciphertext.size());
    int outLen = 0;
    if (EVP_DecryptUpdate(m_ctx, reinterpret_cast<uint8_t *>(plaintext.data()), &outLen,
                          reinterpret_cast<const uint8_t *>(ciphertext.constData()),
                          ciphertext.size()) != 1) {
        plaintext.clear();
        return false;
    }
    plaintext.resize(outLen);
    return true;
}

void Rc4Decryptor::resetStream() {
    QMutexLocker locker(&m_mutex);
    if (m_ctx) EVP_CIPHER_CTX_reset(m_ctx);
    m_streamInitialized = false;
}
