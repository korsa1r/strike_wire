#pragma once

#include <QWidget>
#include <QSplitter>
#include <memory>

#include "model/Packet.h"

class ProtocolTreeWidget;
class HexViewWidget;

class PacketDetailPanel : public QSplitter {
    Q_OBJECT
public:
    explicit PacketDetailPanel(QWidget *parent = nullptr);

    ProtocolTreeWidget *protocolTree() const { return m_protocolTree; }
    HexViewWidget      *hexView()     const { return m_hexView; }

    void displayPacket(std::shared_ptr<Packet> pkt, int storeIndex = -1);
    void clear();

signals:
    void editFieldRequested(std::shared_ptr<Packet> packet, int layerIdx, int fieldIdx);

private:
    ProtocolTreeWidget *m_protocolTree = nullptr;
    HexViewWidget      *m_hexView     = nullptr;
};
