#pragma once
#include <QObject>

class TestTlsDecryptor : public QObject {
    Q_OBJECT
private slots:
    void aes128GcmDecrypt();
    void aes256GcmDecrypt();
    void chacha20Decrypt();
    void aesCbcDecrypt();
    void tagSizeMismatchFails();
    void wrongKeyFails();
    void tls13RecordDecrypt();
    void tls12GcmRecordDecrypt();
    void truncatedRecordFails();
    void nullDecryptorForUnknownSuite();
};
