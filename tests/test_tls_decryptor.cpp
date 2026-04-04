#include "test_tls_decryptor.h"
#include "decrypt/TlsDecryptor.h"
#include "decrypt/Decryptors/AesGcmDecryptor.h"
#include "decrypt/Decryptors/AesCbcDecryptor.h"
#include "decrypt/Decryptors/ChaCha20Decryptor.h"
#include "decrypt/KeyDerivation.h"
#include <QtTest>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <cstring>

static QByteArray randomBytes(int n) {
    QByteArray buf(n, '\0');
    RAND_bytes(reinterpret_cast<unsigned char *>(buf.data()), n);
    return buf;
}

static QByteArray encryptAesGcm(const QByteArray &key, const QByteArray &nonce,
                                const QByteArray &plaintext, const QByteArray &aad) {
    const EVP_CIPHER *cipher = (key.size() == 16) ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                       reinterpret_cast<const uint8_t *>(key.constData()),
                       reinterpret_cast<const uint8_t *>(nonce.constData()));

    int outLen = 0;
    if (!aad.isEmpty())
        EVP_EncryptUpdate(ctx, nullptr, &outLen,
                          reinterpret_cast<const uint8_t *>(aad.constData()), aad.size());

    QByteArray ciphertext(plaintext.size() + 16, '\0');
    EVP_EncryptUpdate(ctx, reinterpret_cast<uint8_t *>(ciphertext.data()),
                      &outLen, reinterpret_cast<const uint8_t *>(plaintext.constData()),
                      plaintext.size());
    int totalLen = outLen;

    EVP_EncryptFinal_ex(ctx, reinterpret_cast<uint8_t *>(ciphertext.data()) + totalLen, &outLen);
    totalLen += outLen;

    uint8_t tag[16];
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(totalLen);
    ciphertext.append(reinterpret_cast<const char *>(tag), 16);
    return ciphertext;
}

static QByteArray encryptChaCha20(const QByteArray &key, const QByteArray &nonce,
                                  const QByteArray &plaintext, const QByteArray &aad) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                       reinterpret_cast<const uint8_t *>(key.constData()),
                       reinterpret_cast<const uint8_t *>(nonce.constData()));

    int outLen = 0;
    if (!aad.isEmpty())
        EVP_EncryptUpdate(ctx, nullptr, &outLen,
                          reinterpret_cast<const uint8_t *>(aad.constData()), aad.size());

    QByteArray ciphertext(plaintext.size() + 16, '\0');
    EVP_EncryptUpdate(ctx, reinterpret_cast<uint8_t *>(ciphertext.data()),
                      &outLen, reinterpret_cast<const uint8_t *>(plaintext.constData()),
                      plaintext.size());
    int totalLen = outLen;

    EVP_EncryptFinal_ex(ctx, reinterpret_cast<uint8_t *>(ciphertext.data()) + totalLen, &outLen);
    totalLen += outLen;

    uint8_t tag[16];
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(totalLen);
    ciphertext.append(reinterpret_cast<const char *>(tag), 16);
    return ciphertext;
}

void TestTlsDecryptor::aes128GcmDecrypt()
{
    QByteArray key = randomBytes(16);
    QByteArray nonce = randomBytes(12);
    QByteArray aad = randomBytes(5);
    QByteArray plain = QByteArrayLiteral("Hello, AES-128-GCM!");

    QByteArray ct = encryptAesGcm(key, nonce, plain, aad);

    AesGcmDecryptor dec(128);
    QByteArray result;
    QVERIFY(dec.decrypt(key, nonce, ct, aad, result));
    QCOMPARE(result, plain);
}

void TestTlsDecryptor::aes256GcmDecrypt()
{
    QByteArray key = randomBytes(32);
    QByteArray nonce = randomBytes(12);
    QByteArray aad;
    QByteArray plain = QByteArrayLiteral("Hello, AES-256-GCM!");

    QByteArray ct = encryptAesGcm(key, nonce, plain, aad);

    AesGcmDecryptor dec(256);
    QByteArray result;
    QVERIFY(dec.decrypt(key, nonce, ct, aad, result));
    QCOMPARE(result, plain);
}

void TestTlsDecryptor::chacha20Decrypt()
{
    QByteArray key = randomBytes(32);
    QByteArray nonce = randomBytes(12);
    QByteArray aad = randomBytes(13);
    QByteArray plain = QByteArrayLiteral("Hello, ChaCha20-Poly1305!");

    QByteArray ct = encryptChaCha20(key, nonce, plain, aad);

    ChaCha20Decryptor dec;
    QByteArray result;
    QVERIFY(dec.decrypt(key, nonce, ct, aad, result));
    QCOMPARE(result, plain);
}

void TestTlsDecryptor::aesCbcDecrypt()
{
    QByteArray key = randomBytes(16);
    QByteArray iv = randomBytes(16);
    QByteArray plain = QByteArrayLiteral("AES-CBC test!!");

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr,
                       reinterpret_cast<const uint8_t *>(key.constData()),
                       reinterpret_cast<const uint8_t *>(iv.constData()));

    QByteArray ct(plain.size() + 32, '\0');
    int outLen = 0;
    EVP_EncryptUpdate(ctx, reinterpret_cast<uint8_t *>(ct.data()), &outLen,
                      reinterpret_cast<const uint8_t *>(plain.constData()), plain.size());
    int totalLen = outLen;
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<uint8_t *>(ct.data()) + totalLen, &outLen);
    totalLen += outLen;
    ct.resize(totalLen);
    EVP_CIPHER_CTX_free(ctx);

    AesCbcDecryptor dec(128);
    QByteArray result;
    QVERIFY(dec.decrypt(key, iv, ct, QByteArray(), result));
    QCOMPARE(result, plain);
}

void TestTlsDecryptor::tagSizeMismatchFails()
{
    QByteArray key = randomBytes(16);
    QByteArray nonce = randomBytes(12);
    QByteArray tooShort(10, 'x');

    AesGcmDecryptor dec(128);
    QByteArray result;
    QVERIFY(!dec.decrypt(key, nonce, tooShort, QByteArray(), result));
}

void TestTlsDecryptor::wrongKeyFails()
{
    QByteArray key = randomBytes(16);
    QByteArray nonce = randomBytes(12);
    QByteArray plain = QByteArrayLiteral("secret data");

    QByteArray ct = encryptAesGcm(key, nonce, plain, QByteArray());

    QByteArray wrongKey = randomBytes(16);
    AesGcmDecryptor dec(128);
    QByteArray result;
    QVERIFY(!dec.decrypt(wrongKey, nonce, ct, QByteArray(), result));
}

void TestTlsDecryptor::tls13RecordDecrypt()
{
    TlsDecryptor decryptor;
    QByteArray writeKey = randomBytes(16);
    QByteArray writeIV = randomBytes(12);
    uint64_t seqNum = 0;

    QByteArray innerPlain = QByteArrayLiteral("hello tls 1.3");
    innerPlain.append(static_cast<char>(0x17));

    QByteArray nonce = writeIV;
    if (nonce.size() < 12) nonce.resize(12);
    uint8_t seqBuf[12]{};
    for (int i = 7; i >= 0; --i) {
        uint64_t s = seqNum;
        seqBuf[11 - (7 - i)] = static_cast<uint8_t>(s & 0xFF);
        s >>= 8;
    }
    for (int i = 0; i < 12; ++i)
        nonce[i] = nonce[i] ^ static_cast<char>(seqBuf[i]);

    uint16_t recLen = static_cast<uint16_t>(innerPlain.size() + 16);
    QByteArray aad(5, '\0');
    aad[0] = 0x17; aad[1] = 0x03; aad[2] = 0x03;
    aad[3] = static_cast<char>((recLen >> 8) & 0xFF);
    aad[4] = static_cast<char>(recLen & 0xFF);

    QByteArray ct = encryptAesGcm(writeKey, nonce, innerPlain, aad);

    QByteArray record(5, '\0');
    record[0] = 0x17;
    record[1] = 0x03; record[2] = 0x03;
    record[3] = static_cast<char>((recLen >> 8) & 0xFF);
    record[4] = static_cast<char>(recLen & 0xFF);
    record.append(ct);

    DerivedKeys keys;
    keys.clientWriteKey = writeKey;
    keys.clientWriteIV = writeIV;

    auto result = decryptor.decryptRecord(
        reinterpret_cast<const uint8_t *>(record.constData()),
        record.size(), keys, true, seqNum, 0x0304, 0x1301);

    QVERIFY(result.success);
    QCOMPARE(result.innerContentType, static_cast<uint8_t>(0x17));
    QCOMPARE(result.plaintext, QByteArrayLiteral("hello tls 1.3"));
}

void TestTlsDecryptor::tls12GcmRecordDecrypt()
{
    TlsDecryptor decryptor;
    QByteArray implicitIV = randomBytes(4);
    QByteArray explicitNonce = randomBytes(8);
    QByteArray writeKey = randomBytes(16);
    uint64_t seqNum = 42;

    QByteArray nonce = implicitIV;
    nonce.append(explicitNonce);

    QByteArray plain = QByteArrayLiteral("tls 1.2 gcm data");
    uint16_t payloadLen = static_cast<uint16_t>(plain.size());

    QByteArray aad(13, '\0');
    char *p = aad.data();
    for (int i = 7; i >= 0; --i)
        p[7 - i] = static_cast<char>((seqNum >> (i * 8)) & 0xFF);
    p[8] = 0x17;
    p[9] = 0x03; p[10] = 0x03;
    p[11] = static_cast<char>((payloadLen >> 8) & 0xFF);
    p[12] = static_cast<char>(payloadLen & 0xFF);

    QByteArray ct = encryptAesGcm(writeKey, nonce, plain, aad);
    uint16_t recLen = static_cast<uint16_t>(8 + ct.size());

    QByteArray record(5, '\0');
    record[0] = 0x17;
    record[1] = 0x03; record[2] = 0x03;
    record[3] = static_cast<char>((recLen >> 8) & 0xFF);
    record[4] = static_cast<char>(recLen & 0xFF);
    record.append(explicitNonce);
    record.append(ct);

    DerivedKeys keys;
    keys.clientWriteKey = writeKey;
    keys.clientWriteIV = implicitIV;

    auto result = decryptor.decryptRecord(
        reinterpret_cast<const uint8_t *>(record.constData()),
        record.size(), keys, true, seqNum, 0x0303, 0x009C);

    QVERIFY(result.success);
    QCOMPARE(result.plaintext, plain);
}

void TestTlsDecryptor::truncatedRecordFails()
{
    TlsDecryptor decryptor;
    uint8_t tiny[3] = {0x17, 0x03, 0x03};
    DerivedKeys keys;

    auto result = decryptor.decryptRecord(tiny, 3, keys, true, 0, 0x0303, 0x009C);
    QVERIFY(!result.success);
}

void TestTlsDecryptor::nullDecryptorForUnknownSuite()
{
    TlsDecryptor decryptor;
    uint8_t record[] = {0x17, 0x03, 0x03, 0x00, 0x20};
    uint8_t payload[32] = {};
    QByteArray fullRecord(reinterpret_cast<const char*>(record), 5);
    fullRecord.append(reinterpret_cast<const char*>(payload), 32);

    DerivedKeys keys;
    keys.clientWriteKey = QByteArray(16, 'k');
    keys.clientWriteIV = QByteArray(12, 'i');

    auto result = decryptor.decryptRecord(
        reinterpret_cast<const uint8_t *>(fullRecord.constData()),
        fullRecord.size(), keys, true, 0, 0x0303, 0xFFFF);
    QVERIFY(!result.success);
}
