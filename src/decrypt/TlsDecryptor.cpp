#include "TlsDecryptor.h"
#include "Decryptors/IDecryptor.h"
#include <cstring>

TlsDecryptor::TlsDecryptor() = default;

IDecryptor *TlsDecryptor::getDecryptor(uint16_t cipherSuite) {
    switch (cipherSuite) {
        case 0x009C: case 0x1301:
            return &m_aes128gcm;
        case 0x009D: case 0x1302:
            return &m_aes256gcm;
        case 0x002F: case 0x003C:
            return &m_aes128cbc;
        case 0x0035: case 0x003D:
            return &m_aes256cbc;
        case 0xCCA8: case 0x1303:
            return &m_chacha;
        default:
            return nullptr;
    }
}

QByteArray TlsDecryptor::buildNonceTls12(const QByteArray &implicitIv,
                                           const uint8_t *explicitNonce,
                                           uint64_t) const {
    QByteArray nonce = implicitIv;
    if (nonce.size() < 4) nonce.resize(4);
    nonce.append(reinterpret_cast<const char *>(explicitNonce), 8);
    return nonce;
}

QByteArray TlsDecryptor::buildNonceTls13(const QByteArray &iv, uint64_t seqNum) const {
    QByteArray nonce = iv;
    if (nonce.size() < 12) nonce.resize(12);

    uint8_t seqBuf[12]{};
    for (int i = 7; i >= 0; --i) {
        seqBuf[11 - (7 - i)] = static_cast<uint8_t>(seqNum & 0xFF);
        seqNum >>= 8;
    }

    char *n = nonce.data();
    for (int i = 0; i < 12; ++i)
        n[i] ^= static_cast<char>(seqBuf[i]);

    return nonce;
}

QByteArray TlsDecryptor::buildAadTls12(uint64_t seqNum, uint8_t contentType,
                                         uint16_t version, uint16_t payloadLen) const {
    QByteArray aad(13, '\0');
    char *p = aad.data();

    for (int i = 7; i >= 0; --i) {
        p[7 - i] = static_cast<char>((seqNum >> (i * 8)) & 0xFF);
    }
    p[8] = static_cast<char>(contentType);
    p[9] = static_cast<char>((version >> 8) & 0xFF);
    p[10] = static_cast<char>(version & 0xFF);
    p[11] = static_cast<char>((payloadLen >> 8) & 0xFF);
    p[12] = static_cast<char>(payloadLen & 0xFF);

    return aad;
}

QByteArray TlsDecryptor::buildAadTls13(uint16_t recordLen) const {
    QByteArray aad(5, '\0');
    char *p = aad.data();
    p[0] = 0x17;
    p[1] = 0x03;
    p[2] = 0x03;
    p[3] = static_cast<char>((recordLen >> 8) & 0xFF);
    p[4] = static_cast<char>(recordLen & 0xFF);
    return aad;
}

TlsDecryptResult TlsDecryptor::decryptRecord(const uint8_t *record, size_t recordLen,
                                               const DerivedKeys &keys, bool isClient,
                                               uint64_t seqNum, uint16_t tlsVersion,
                                               uint16_t cipherSuite) {
    TlsDecryptResult result;

    if (recordLen < 5) return result;

    uint8_t contentType = record[0];
    uint16_t recVersion = (static_cast<uint16_t>(record[1]) << 8) | record[2];
    uint16_t recLen = (static_cast<uint16_t>(record[3]) << 8) | record[4];
    (void)recVersion;

    if (5 + recLen > recordLen) return result;

    const uint8_t *payload = record + 5;
    bool isTls13 = (tlsVersion == 0x0304) || KeyDerivation::isTls13Suite(cipherSuite);
    bool isGcmOrChacha = (cipherSuite == 0x009C || cipherSuite == 0x009D ||
                           cipherSuite == 0x1301 || cipherSuite == 0x1302 ||
                           cipherSuite == 0xCCA8 || cipherSuite == 0x1303);

    const QByteArray &writeKey = isClient ? keys.clientWriteKey : keys.serverWriteKey;
    const QByteArray &writeIV = isClient ? keys.clientWriteIV : keys.serverWriteIV;

    IDecryptor *decryptor = getDecryptor(cipherSuite);
    if (!decryptor) return result;
    int tag = decryptor->tagSize();
    QByteArray plaintext;

    if (isTls13 && isGcmOrChacha) {
        if (tag <= 0 || recLen < static_cast<uint16_t>(tag)) return result;

        QByteArray nonce = buildNonceTls13(writeIV, seqNum);
        QByteArray aad = buildAadTls13(recLen);

        QByteArray ciphertext(reinterpret_cast<const char *>(payload), recLen);

        if (!decryptor->decrypt(writeKey, nonce, ciphertext, aad, plaintext))
            return result;

        while (!plaintext.isEmpty() && plaintext.back() == '\0')
            plaintext.chop(1);

        if (!plaintext.isEmpty()) {
            result.innerContentType = static_cast<uint8_t>(plaintext.back());
            plaintext.chop(1);
        }
    } else if (isGcmOrChacha) {
        if (recLen < 8 + tag) return result;

        QByteArray nonce = buildNonceTls12(writeIV, payload, seqNum);
        uint16_t ciphertextLen = recLen - 8;
        QByteArray aad = buildAadTls12(seqNum, contentType, recVersion, ciphertextLen - tag);
        QByteArray ciphertext(reinterpret_cast<const char *>(payload + 8), ciphertextLen);

        if (!decryptor->decrypt(writeKey, nonce, ciphertext, aad, plaintext))
            return result;

        result.innerContentType = contentType;
    } else {
        if (recLen < 32) return result;

        QByteArray iv(reinterpret_cast<const char *>(payload), 16);
        QByteArray ciphertext(reinterpret_cast<const char *>(payload + 16), recLen - 16);

        if (!decryptor->decrypt(writeKey, iv, ciphertext, QByteArray(), plaintext))
            return result;

        result.innerContentType = contentType;
    }

    result.success = true;
    result.plaintext = std::move(plaintext);
    return result;
}
