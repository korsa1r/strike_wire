#pragma once

#include "IDecryptor.h"

class AesGcmDecryptor : public IDecryptor {
public:
    explicit AesGcmDecryptor(int keyBits);
    ~AesGcmDecryptor() override = default;

    bool decrypt(const QByteArray &key, const QByteArray &nonce,
                 const QByteArray &ciphertext, const QByteArray &aad,
                 QByteArray &plaintext) override;

    int keySize() const override { return m_keyBytes; }
    int nonceSize() const override { return 12; }
    int tagSize() const override { return 16; }

private:
    int m_keyBytes;
};
