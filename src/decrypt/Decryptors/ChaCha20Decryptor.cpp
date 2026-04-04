#include "ChaCha20Decryptor.h"
#include <openssl/evp.h>

bool ChaCha20Decryptor::decrypt(const QByteArray &key, const QByteArray &nonce,
                                 const QByteArray &ciphertext, const QByteArray &aad,
                                 QByteArray &plaintext) {
    if (key.size() != 32 || nonce.size() != 12) return false;
    if (ciphertext.size() < 16) return false;

    int cipherLen = ciphertext.size() - 16;
    const auto *tag = reinterpret_cast<const uint8_t *>(ciphertext.constData() + cipherLen);
    const auto *enc = reinterpret_cast<const uint8_t *>(ciphertext.constData());

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                               reinterpret_cast<const uint8_t *>(key.constData()),
                               reinterpret_cast<const uint8_t *>(nonce.constData())) != 1) break;

        int outLen = 0;
        if (!aad.isEmpty()) {
            if (EVP_DecryptUpdate(ctx, nullptr, &outLen,
                                  reinterpret_cast<const uint8_t *>(aad.constData()),
                                  aad.size()) != 1) break;
        }

        plaintext.resize(cipherLen);
        if (EVP_DecryptUpdate(ctx, reinterpret_cast<uint8_t *>(plaintext.data()),
                              &outLen, enc, cipherLen) != 1) break;
        int totalLen = outLen;

        uint8_t tagCopy[16];
        std::memcpy(tagCopy, tag, 16);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tagCopy) != 1) break;

        int finalLen = 0;
        if (EVP_DecryptFinal_ex(ctx, reinterpret_cast<uint8_t *>(plaintext.data()) + totalLen,
                                &finalLen) != 1) break;
        totalLen += finalLen;
        plaintext.resize(totalLen);
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) plaintext.clear();
    return ok;
}
