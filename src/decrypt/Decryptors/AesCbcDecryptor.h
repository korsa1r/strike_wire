#pragma once

#include "IDecryptor.h"

class AesCbcDecryptor : public IDecryptor {
public:
    explicit AesCbcDecryptor(int keyBits);
    ~AesCbcDecryptor() override = default;

    bool decrypt(const QByteArray &key, const QByteArray &nonce,
                 const QByteArray &ciphertext, const QByteArray &aad,
                 QByteArray &plaintext) override;

    bool decryptWithMac(const QByteArray &encKey, const QByteArray &macKey,
                        const QByteArray &iv, const QByteArray &ciphertext,
                        uint64_t seqNum, uint8_t contentType, uint16_t version,
                        QByteArray &plaintext);

    int keySize() const override { return m_keyBytes; }
    int nonceSize() const override { return 16; }

private:
    int m_keyBytes;
    bool removePkcs7Padding(QByteArray &data);
};
