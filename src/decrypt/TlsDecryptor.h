#pragma once

#include "KeyDerivation.h"
#include "Decryptors/IDecryptor.h"
#include "Decryptors/AesGcmDecryptor.h"
#include "Decryptors/AesCbcDecryptor.h"
#include "Decryptors/ChaCha20Decryptor.h"
#include <QByteArray>
#include <cstdint>
#include <memory>

struct TlsDecryptResult {
    bool success = false;
    QByteArray plaintext;
    uint8_t innerContentType = 0x17;
};

class TlsDecryptor {
public:
    TlsDecryptor();

    TlsDecryptResult decryptRecord(const uint8_t *record, size_t recordLen,
                                    const DerivedKeys &keys, bool isClient,
                                    uint64_t seqNum, uint16_t tlsVersion,
                                    uint16_t cipherSuite);

private:
    QByteArray buildNonceTls12(const QByteArray &implicitIv,
                                const uint8_t *explicitNonce, uint64_t seqNum) const;
    QByteArray buildNonceTls13(const QByteArray &iv, uint64_t seqNum) const;
    QByteArray buildAadTls12(uint64_t seqNum, uint8_t contentType,
                              uint16_t version, uint16_t payloadLen) const;
    QByteArray buildAadTls13(uint16_t recordLen) const;

    IDecryptor *getDecryptor(uint16_t cipherSuite);

    AesGcmDecryptor m_aes128gcm{128};
    AesGcmDecryptor m_aes256gcm{256};
    AesCbcDecryptor m_aes128cbc{128};
    AesCbcDecryptor m_aes256cbc{256};
    ChaCha20Decryptor m_chacha;
};
