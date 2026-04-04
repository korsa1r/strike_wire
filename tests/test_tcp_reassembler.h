#pragma once
#include <QObject>

class TestTcpReassembler : public QObject {
    Q_OBJECT
private slots:
    void ignoresNonTcp();
    void createsStream();
    void streamKeyNormalization();
    void reassemblesData();
    void identifiesClientServer();
    void clearResetsState();
    void streamForPacketLookup();
    void streamIndexForUnknown();
    void outOfOrderReassembly();
    void duplicateSegments();
    void gapDetectionSmall();
    void gapDetectionLarge();
    void bidirectionalData();
    void sequenceWraparound();
    void multipleStreams();
};
