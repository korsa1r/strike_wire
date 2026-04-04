#pragma once

#include <QByteArray>
#include <openssl/crypto.h>

inline void secureWipe(QByteArray &ba) {
    if (!ba.isEmpty()) OPENSSL_cleanse(ba.data(), ba.size());
    ba.clear();
}

enum class CipherType {
    AES_128_GCM,
    AES_256_GCM,
    AES_128_CBC_SHA,
    AES_256_CBC_SHA,
    AES_128_CBC_SHA256,
    AES_256_CBC_SHA256,
    CHACHA20_POLY1305,
    RC4_128_SHA
};

class IDecryptor {
public:
    virtual ~IDecryptor() = default;

    virtual bool decrypt(const QByteArray &key, const QByteArray &nonce,
                         const QByteArray &ciphertext, const QByteArray &aad,
                         QByteArray &plaintext) = 0;

    virtual int keySize() const = 0;
    virtual int nonceSize() const = 0;
    virtual int tagSize() const { return 0; }
};
