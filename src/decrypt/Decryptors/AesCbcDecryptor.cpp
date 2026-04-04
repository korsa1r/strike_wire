#include "AesCbcDecryptor.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <cstring>

AesCbcDecryptor::AesCbcDecryptor(int keyBits) : m_keyBytes(keyBits / 8) {}

bool AesCbcDecryptor::decrypt(const QByteArray &key, const QByteArray &nonce,
                               const QByteArray &ciphertext, const QByteArray &,
                               QByteArray &plaintext) {
    if (key.size() != m_keyBytes || nonce.size() != 16) return false;
    if (ciphertext.isEmpty() || ciphertext.size() % 16 != 0) return false;

    const EVP_CIPHER *cipher = (m_keyBytes == 16) ? EVP_aes_128_cbc() : EVP_aes_256_cbc();

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, cipher, nullptr,
                               reinterpret_cast<const uint8_t *>(key.constData()),
                               reinterpret_cast<const uint8_t *>(nonce.constData())) != 1) break;

        EVP_CIPHER_CTX_set_padding(ctx, 0);

        plaintext.resize(ciphertext.size());
        int outLen = 0;
        if (EVP_DecryptUpdate(ctx, reinterpret_cast<uint8_t *>(plaintext.data()), &outLen,
                              reinterpret_cast<const uint8_t *>(ciphertext.constData()),
                              ciphertext.size()) != 1) break;
        int totalLen = outLen;

        int finalLen = 0;
        if (EVP_DecryptFinal_ex(ctx, reinterpret_cast<uint8_t *>(plaintext.data()) + totalLen,
                                &finalLen) != 1) break;
        totalLen += finalLen;
        plaintext.resize(totalLen);
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) { plaintext.clear(); return false; }
    return removePkcs7Padding(plaintext);
}

bool AesCbcDecryptor::decryptWithMac(const QByteArray &encKey, const QByteArray &macKey,
                                      const QByteArray &iv, const QByteArray &ciphertext,
                                      uint64_t seqNum, uint8_t contentType, uint16_t version,
                                      QByteArray &plaintext) {
    QByteArray decrypted;
    if (!decrypt(encKey, iv, ciphertext, QByteArray(), decrypted)) return false;

    int macLen = 20;
    if (macKey.size() == 32) macLen = 32;

    if (decrypted.size() < macLen) return false;

    int dataLen = decrypted.size() - macLen;
    QByteArray data = decrypted.left(dataLen);
    QByteArray mac = decrypted.mid(dataLen, macLen);

    uint8_t seqBuf[8];
    for (int i = 7; i >= 0; --i) {
        seqBuf[i] = static_cast<uint8_t>(seqNum & 0xFF);
        seqNum >>= 8;
    }

    uint16_t dataLenNet = static_cast<uint16_t>(data.size());
    uint8_t recordHeader[5];
    recordHeader[0] = contentType;
    recordHeader[1] = static_cast<uint8_t>(version >> 8);
    recordHeader[2] = static_cast<uint8_t>(version & 0xFF);
    recordHeader[3] = static_cast<uint8_t>(dataLenNet >> 8);
    recordHeader[4] = static_cast<uint8_t>(dataLenNet & 0xFF);

    const EVP_MD *md = (macLen == 32) ? EVP_sha256() : EVP_sha1();
    uint8_t computedMac[EVP_MAX_MD_SIZE];
    unsigned int computedLen = 0;

    HMAC_CTX *hmacCtx = HMAC_CTX_new();
    if (!hmacCtx) return false;

    bool hmacOk = true;
    if (HMAC_Init_ex(hmacCtx, macKey.constData(), macKey.size(), md, nullptr) != 1)
        hmacOk = false;
    if (hmacOk && HMAC_Update(hmacCtx, seqBuf, 8) != 1)
        hmacOk = false;
    if (hmacOk && HMAC_Update(hmacCtx, recordHeader, 5) != 1)
        hmacOk = false;
    if (hmacOk && HMAC_Update(hmacCtx, reinterpret_cast<const uint8_t *>(data.constData()), data.size()) != 1)
        hmacOk = false;
    if (hmacOk && HMAC_Final(hmacCtx, computedMac, &computedLen) != 1)
        hmacOk = false;
    HMAC_CTX_free(hmacCtx);

    if (!hmacOk) return false;

    int cmpResult = CRYPTO_memcmp(computedMac, mac.constData(), macLen);
    bool lenMatch = (static_cast<int>(computedLen) == macLen);
    if (!lenMatch || cmpResult != 0) return false;

    plaintext = data;
    return true;
}

bool AesCbcDecryptor::removePkcs7Padding(QByteArray &data) {
    if (data.isEmpty()) return false;
    uint8_t padLen = static_cast<uint8_t>(data.back());
    unsigned good = static_cast<unsigned>(padLen) - 1u < 16u ? 1u : 0u;
    good &= static_cast<unsigned>(padLen) <= static_cast<unsigned>(data.size()) ? 1u : 0u;
    uint8_t mask = 0;
    for (int i = 0; i < data.size(); ++i) {
        uint8_t inPad = static_cast<uint8_t>(i >= data.size() - static_cast<int>(padLen));
        mask |= inPad & (static_cast<uint8_t>(data[i]) ^ padLen);
    }
    good &= (mask == 0) ? 1u : 0u;
    if (!good) return false;
    data.chop(padLen);
    return true;
}
