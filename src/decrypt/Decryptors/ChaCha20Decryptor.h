#pragma once

#include "IDecryptor.h"

class ChaCha20Decryptor : public IDecryptor {
public:
    ChaCha20Decryptor() = default;
    ~ChaCha20Decryptor() override = default;

    bool decrypt(const QByteArray &key, const QByteArray &nonce,
                 const QByteArray &ciphertext, const QByteArray &aad,
                 QByteArray &plaintext) override;

    int keySize() const override { return 32; }
    int nonceSize() const override { return 12; }
    int tagSize() const override { return 16; }
};
