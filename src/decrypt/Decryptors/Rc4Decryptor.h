#pragma once

#include "IDecryptor.h"
#include <QMutex>
#include <openssl/evp.h>

class Rc4Decryptor : public IDecryptor {
public:
    Rc4Decryptor();
    ~Rc4Decryptor() override;

    bool decrypt(const QByteArray &key, const QByteArray &nonce,
                 const QByteArray &ciphertext, const QByteArray &aad,
                 QByteArray &plaintext) override;

    bool initStream(const QByteArray &key);
    bool decryptStream(const QByteArray &ciphertext, QByteArray &plaintext);
    void resetStream();

    int keySize() const override { return 16; }
    int nonceSize() const override { return 0; }

private:
    mutable QMutex m_mutex;
    EVP_CIPHER_CTX *m_ctx = nullptr;
    bool m_streamInitialized = false;
};
