#pragma once

#include <QTreeWidget>
#include <QVector>
#include <functional>
#include <memory>
#include "model/Packet.h"
#include "parsers/ParserChain.h"

struct StreamInfo {
    QString protoName;
    int streamIndex = -1;
    QString endpointA;
    QString endpointB;
    int totalPackets = 0;
    struct PacketEntry {
        int storeIndex;
        int packetId;
        QString protocol;
    };
    QVector<PacketEntry> packets;
};

using StreamInfoResolver = std::function<StreamInfo(int storeIndex, const Packet &pkt)>;

class ProtocolTreeWidget : public QTreeWidget {
    Q_OBJECT
public:
    explicit ProtocolTreeWidget(QWidget *parent = nullptr);

    void displayPacket(std::shared_ptr<Packet> packet, int storeIndex = -1);
    void setStreamInfoResolver(StreamInfoResolver resolver);

signals:
    void fieldEdited(int layerIndex, int fieldIndex, const QString &newValue);
    void fieldSelected(size_t byteOffset, size_t byteLength);
    void editFieldRequested(std::shared_ptr<Packet> packet, int layerIndex, int fieldIndex);
    void linkNavigateRequested(int storeIndex);

private slots:
    void onItemDoubleClicked(QTreeWidgetItem *item, int column);
    void onItemClicked(QTreeWidgetItem *item, int column);

private:
    void displayStreamInfo();
    void updateArrow(QTreeWidgetItem *item, bool expanded);

    std::shared_ptr<Packet> m_currentPacket;
    int m_currentStoreIndex = -1;
    ParserChain m_parserChain;
    StreamInfoResolver m_streamInfoResolver;
    QTreeWidgetItem *m_streamRoot = nullptr;
};
