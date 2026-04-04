#pragma once

#include "Decryptors/IDecryptor.h"
#include <QByteArray>
#include <cstdint>

struct DerivedKeys {
    QByteArray clientWriteKey, serverWriteKey;
    QByteArray clientWriteIV, serverWriteIV;
    QByteArray clientMacKey, serverMacKey;
};

class KeyDerivation {
public:
    static QByteArray hmacSha256(const QByteArray &key, const QByteArray &data);
    static QByteArray hmacSha384(const QByteArray &key, const QByteArray &data);

    static QByteArray pHash256(const QByteArray &secret, const QByteArray &seed, int outputLen);
    static QByteArray pHash384(const QByteArray &secret, const QByteArray &seed, int outputLen);

    static QByteArray tls12Prf(const QByteArray &secret, const char *label,
                                const QByteArray &seed, int outputLen);
    static QByteArray tls12Prf384(const QByteArray &secret, const char *label,
                                   const QByteArray &seed, int outputLen);

    static DerivedKeys tls12DeriveTrafficKeys(const QByteArray &masterSecret,
                                               const QByteArray &serverRandom,
                                               const QByteArray &clientRandom,
                                               uint16_t cipherSuite);

    static QByteArray hkdfExtract256(const QByteArray &salt, const QByteArray &ikm);
    static QByteArray hkdfExpand256(const QByteArray &prk, const QByteArray &info, int length);
    static QByteArray hkdfExpand384(const QByteArray &prk, const QByteArray &info, int length);

    static QByteArray hkdfExpandLabel(const QByteArray &secret, const char *label,
                                       const QByteArray &context, int length);
    static QByteArray hkdfExpandLabel384(const QByteArray &secret, const char *label,
                                          const QByteArray &context, int length);

    static DerivedKeys tls13DeriveTrafficKeys(const QByteArray &clientTrafficSecret,
                                               const QByteArray &serverTrafficSecret,
                                               uint16_t cipherSuite);

    static int keyLenForCipher(uint16_t cipherSuite);
    static int ivLenForCipher(uint16_t cipherSuite);
    static int macLenForCipher(uint16_t cipherSuite);
    static bool isTls13Suite(uint16_t cipherSuite);
    static bool isSha384Suite(uint16_t cipherSuite);
};
