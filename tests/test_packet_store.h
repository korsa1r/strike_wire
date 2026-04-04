#pragma once
#include <QObject>

class TestPacketStore : public QObject {
    Q_OBJECT
private slots:
    void initiallyEmpty();
    void appendBatch();
    void appendMultipleBatches();
    void packetAtValid();
    void packetAtOutOfRange();
    void clear();
    void overflow();
    void configurableLimit();
    void strictCapNeverExceeded();
    void changeLimitDownward();
    void changeLimitUpward();
};
