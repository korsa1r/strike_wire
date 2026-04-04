#pragma once
#include <QObject>

class TestPcapFile : public QObject {
    Q_OBJECT
private slots:
    void writeAndReadBack();
    void readNonExistent();
    void readTruncated();
    void writeEmptyList();
};
