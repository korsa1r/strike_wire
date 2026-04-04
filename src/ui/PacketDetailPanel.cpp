#include "PacketDetailPanel.h"
#include "ProtocolTreeWidget.h"
#include "HexViewWidget.h"

PacketDetailPanel::PacketDetailPanel(QWidget *parent)
    : QSplitter(Qt::Horizontal, parent)
{
    m_protocolTree = new ProtocolTreeWidget;
    m_hexView = new HexViewWidget;

    addWidget(m_protocolTree);
    addWidget(m_hexView);
    setStretchFactor(0, 1);
    setStretchFactor(1, 1);

    connect(m_protocolTree, &ProtocolTreeWidget::fieldSelected,
            this, [this](size_t byteOffset, size_t byteLength) {
        if (byteLength > 0)
            m_hexView->highlightRange(byteOffset, byteLength);
    });

    connect(m_protocolTree, &ProtocolTreeWidget::editFieldRequested,
            this, &PacketDetailPanel::editFieldRequested);
}

void PacketDetailPanel::displayPacket(std::shared_ptr<Packet> pkt, int storeIndex) {
    m_protocolTree->displayPacket(pkt, storeIndex);
    if (pkt)
        m_hexView->setData(pkt->rawData);
    else
        m_hexView->setData({});
}

void PacketDetailPanel::clear() {
    m_protocolTree->displayPacket(nullptr);
    m_hexView->setData({});
}
