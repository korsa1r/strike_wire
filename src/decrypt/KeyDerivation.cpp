#include "KeyDerivation.h"
#include "Decryptors/IDecryptor.h"
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <cstring>

QByteArray KeyDerivation::hmacSha256(const QByteArray &key, const QByteArray &data) {
    unsigned char out[32];
    unsigned int outLen = 32;
    HMAC(EVP_sha256(),
         key.constData(), key.size(),
         reinterpret_cast<const unsigned char *>(data.constData()), data.size(),
         out, &outLen);
    return QByteArray(reinterpret_cast<const char *>(out), static_cast<int>(outLen));
}

QByteArray KeyDerivation::hmacSha384(const QByteArray &key, const QByteArray &data) {
    unsigned char out[48];
    unsigned int outLen = 48;
    HMAC(EVP_sha384(),
         key.constData(), key.size(),
         reinterpret_cast<const unsigned char *>(data.constData()), data.size(),
         out, &outLen);
    return QByteArray(reinterpret_cast<const char *>(out), static_cast<int>(outLen));
}

QByteArray KeyDerivation::pHash256(const QByteArray &secret, const QByteArray &seed, int outputLen) {
    QByteArray result;
    result.reserve(outputLen);
    QByteArray a = seed;

    while (result.size() < outputLen) {
        a = hmacSha256(secret, a);
        QByteArray chunk = hmacSha256(secret, a + seed);
        result.append(chunk);
    }

    return result.left(outputLen);
}

QByteArray KeyDerivation::pHash384(const QByteArray &secret, const QByteArray &seed, int outputLen) {
    QByteArray result;
    result.reserve(outputLen);
    QByteArray a = seed;

    while (result.size() < outputLen) {
        a = hmacSha384(secret, a);
        QByteArray chunk = hmacSha384(secret, a + seed);
        result.append(chunk);
    }

    return result.left(outputLen);
}

QByteArray KeyDerivation::tls12Prf(const QByteArray &secret, const char *label,
                                    const QByteArray &seed, int outputLen) {
    QByteArray labelBytes(label, static_cast<int>(std::strlen(label)));
    QByteArray fullSeed = labelBytes + seed;
    return pHash256(secret, fullSeed, outputLen);
}

QByteArray KeyDerivation::tls12Prf384(const QByteArray &secret, const char *label,
                                       const QByteArray &seed, int outputLen) {
    QByteArray labelBytes(label, static_cast<int>(std::strlen(label)));
    QByteArray fullSeed = labelBytes + seed;
    return pHash384(secret, fullSeed, outputLen);
}

int KeyDerivation::keyLenForCipher(uint16_t cipherSuite) {
    switch (cipherSuite) {
        case 0x009C: case 0x002F: case 0x003C: case 0x1301:
            return 16;
        case 0x009D: case 0x0035: case 0x003D: case 0x1302:
            return 32;
        case 0xCCA8: case 0x1303:
            return 32;
        case 0x0004:
            return 16;
        default:
            return 16;
    }
}

int KeyDerivation::ivLenForCipher(uint16_t cipherSuite) {
    switch (cipherSuite) {
        case 0x009C: case 0x009D: case 0x1301: case 0x1302:
            return 12;
        case 0xCCA8: case 0x1303:
            return 12;
        case 0x002F: case 0x0035: case 0x003C: case 0x003D:
            return 16;
        case 0x0004:
            return 0;
        default:
            return 12;
    }
}

int KeyDerivation::macLenForCipher(uint16_t cipherSuite) {
    switch (cipherSuite) {
        case 0x002F: case 0x0035:
            return 20;
        case 0x003C: case 0x003D:
            return 32;
        default:
            return 0;
    }
}

bool KeyDerivation::isTls13Suite(uint16_t cipherSuite) {
    return cipherSuite == 0x1301 || cipherSuite == 0x1302 || cipherSuite == 0x1303;
}

bool KeyDerivation::isSha384Suite(uint16_t cipherSuite) {
    return cipherSuite == 0x1302 || cipherSuite == 0x009D || cipherSuite == 0x003D;
}

DerivedKeys KeyDerivation::tls12DeriveTrafficKeys(
        const QByteArray &masterSecret,
        const QByteArray &serverRandom,
        const QByteArray &clientRandom,
        uint16_t cipherSuite) {
    int keyLen = keyLenForCipher(cipherSuite);
    int ivLen = ivLenForCipher(cipherSuite);
    int macLen = macLenForCipher(cipherSuite);

    int totalLen = 2 * macLen + 2 * keyLen + 2 * ivLen;

    QByteArray seed = serverRandom + clientRandom;

    QByteArray material;
    if (isSha384Suite(cipherSuite))
        material = tls12Prf384(masterSecret, "key expansion", seed, totalLen);
    else
        material = tls12Prf(masterSecret, "key expansion", seed, totalLen);

    DerivedKeys keys;
    int pos = 0;
    keys.clientMacKey = material.mid(pos, macLen); pos += macLen;
    keys.serverMacKey = material.mid(pos, macLen); pos += macLen;
    keys.clientWriteKey = material.mid(pos, keyLen); pos += keyLen;
    keys.serverWriteKey = material.mid(pos, keyLen); pos += keyLen;
    keys.clientWriteIV = material.mid(pos, ivLen); pos += ivLen;
    keys.serverWriteIV = material.mid(pos, ivLen);

    secureWipe(material);
    secureWipe(seed);
    return keys;
}

QByteArray KeyDerivation::hkdfExtract256(const QByteArray &salt, const QByteArray &ikm) {
    return hmacSha256(salt.isEmpty() ? QByteArray(32, '\0') : salt, ikm);
}

QByteArray KeyDerivation::hkdfExpand256(const QByteArray &prk, const QByteArray &info, int length) {
    QByteArray result;
    result.reserve(length);
    QByteArray t;
    uint8_t counter = 1;

    while (result.size() < length) {
        QByteArray input = t + info + QByteArray(reinterpret_cast<const char *>(&counter), 1);
        t = hmacSha256(prk, input);
        result.append(t);
        ++counter;
    }

    return result.left(length);
}

QByteArray KeyDerivation::hkdfExpandLabel(const QByteArray &secret, const char *label,
                                           const QByteArray &context, int length) {
    QByteArray fullLabel = QByteArray("tls13 ") + QByteArray(label);

    QByteArray hkdfLabel;
    uint8_t lenBuf[2];
    lenBuf[0] = static_cast<uint8_t>(length >> 8);
    lenBuf[1] = static_cast<uint8_t>(length & 0xFF);
    hkdfLabel.append(reinterpret_cast<const char *>(lenBuf), 2);

    uint8_t labelLen = static_cast<uint8_t>(fullLabel.size());
    hkdfLabel.append(static_cast<char>(labelLen));
    hkdfLabel.append(fullLabel);

    uint8_t contextLen = static_cast<uint8_t>(context.size());
    hkdfLabel.append(static_cast<char>(contextLen));
    hkdfLabel.append(context);

    return hkdfExpand256(secret, hkdfLabel, length);
}

QByteArray KeyDerivation::hkdfExpand384(const QByteArray &prk, const QByteArray &info, int length) {
    QByteArray result;
    result.reserve(length);
    QByteArray t;
    uint8_t counter = 1;

    while (result.size() < length) {
        QByteArray input = t + info + QByteArray(reinterpret_cast<const char *>(&counter), 1);
        t = hmacSha384(prk, input);
        result.append(t);
        ++counter;
    }

    return result.left(length);
}

QByteArray KeyDerivation::hkdfExpandLabel384(const QByteArray &secret, const char *label,
                                              const QByteArray &context, int length) {
    QByteArray fullLabel = QByteArray("tls13 ") + QByteArray(label);

    QByteArray hkdfLabel;
    uint8_t lenBuf[2];
    lenBuf[0] = static_cast<uint8_t>(length >> 8);
    lenBuf[1] = static_cast<uint8_t>(length & 0xFF);
    hkdfLabel.append(reinterpret_cast<const char *>(lenBuf), 2);

    uint8_t labelLen = static_cast<uint8_t>(fullLabel.size());
    hkdfLabel.append(static_cast<char>(labelLen));
    hkdfLabel.append(fullLabel);

    uint8_t contextLen = static_cast<uint8_t>(context.size());
    hkdfLabel.append(static_cast<char>(contextLen));
    hkdfLabel.append(context);

    return hkdfExpand384(secret, hkdfLabel, length);
}

DerivedKeys KeyDerivation::tls13DeriveTrafficKeys(const QByteArray &clientTrafficSecret,
                                                    const QByteArray &serverTrafficSecret,
                                                    uint16_t cipherSuite) {
    int keyLen = keyLenForCipher(cipherSuite);
    bool sha384 = isSha384Suite(cipherSuite);

    DerivedKeys keys;
    if (sha384) {
        keys.clientWriteKey = hkdfExpandLabel384(clientTrafficSecret, "key", QByteArray(), keyLen);
        keys.clientWriteIV  = hkdfExpandLabel384(clientTrafficSecret, "iv", QByteArray(), 12);
        keys.serverWriteKey = hkdfExpandLabel384(serverTrafficSecret, "key", QByteArray(), keyLen);
        keys.serverWriteIV  = hkdfExpandLabel384(serverTrafficSecret, "iv", QByteArray(), 12);
    } else {
        keys.clientWriteKey = hkdfExpandLabel(clientTrafficSecret, "key", QByteArray(), keyLen);
        keys.clientWriteIV  = hkdfExpandLabel(clientTrafficSecret, "iv", QByteArray(), 12);
        keys.serverWriteKey = hkdfExpandLabel(serverTrafficSecret, "key", QByteArray(), keyLen);
        keys.serverWriteIV  = hkdfExpandLabel(serverTrafficSecret, "iv", QByteArray(), 12);
    }

    return keys;
}
