#include "ProtocolTreeWidget.h"
#include "ProtocolColors.h"
#include "settings/AppSettings.h"
#include <QVariant>

ProtocolTreeWidget::ProtocolTreeWidget(QWidget *parent) : QTreeWidget(parent) {
    setHeaderLabel("Protocol Details");
    setColumnCount(1);

    connect(this, &QTreeWidget::itemDoubleClicked,
            this, &ProtocolTreeWidget::onItemDoubleClicked);
    connect(this, &QTreeWidget::itemClicked,
            this, &ProtocolTreeWidget::onItemClicked);
    connect(this, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem *item) {
        QString text = item->text(0);
        if (!text.isEmpty() && (text[0] == QChar(0x25BC) || text[0] == QChar(0x25B6)))
            updateArrow(item, true);
    });
    connect(this, &QTreeWidget::itemCollapsed, this, [this](QTreeWidgetItem *item) {
        QString text = item->text(0);
        if (!text.isEmpty() && (text[0] == QChar(0x25BC) || text[0] == QChar(0x25B6)))
            updateArrow(item, false);
    });
}

void ProtocolTreeWidget::setStreamInfoResolver(StreamInfoResolver resolver)
{
    m_streamInfoResolver = std::move(resolver);
}

void ProtocolTreeWidget::displayPacket(std::shared_ptr<Packet> packet, int storeIndex) {
    if (packet == m_currentPacket && packet) return;

    m_currentPacket = packet;
    m_currentStoreIndex = storeIndex;
    m_streamRoot = nullptr;
    clear();

    if (!packet) return;

    auto tc = AppSettings::currentColors();

    for (int li = 0; li < static_cast<int>(packet->layers.size()); ++li) {
        const auto &layer = packet->layers[li];
        auto *layerItem = new QTreeWidgetItem(this);

        layerItem->setText(0, QStringLiteral("\u25BC ") + layer->summary());
        layerItem->setExpanded(true);

        QFont headerFont = layerItem->font(0);
        headerFont.setBold(true);
        layerItem->setFont(0, headerFont);

        QColor color = protocolColor(layer->name());
        layerItem->setForeground(0, color);

        auto fieldList = layer->fields();
        for (int fi = 0; fi < fieldList.size(); ++fi) {
            const auto &field = fieldList[fi];
            auto *fieldItem = new QTreeWidgetItem(layerItem);

            QString label;
            if (field.byteLength > 0) {
                label = QString("%1: %2  [%3:%4]")
                    .arg(field.name, field.displayValue)
                    .arg(field.byteOffset)
                    .arg(field.byteLength);
            } else {
                label = QString("%1: %2").arg(field.name, field.displayValue);
            }
            fieldItem->setText(0, label);

            QVariantList meta;
            meta << li << fi;
            fieldItem->setData(0, Qt::UserRole, meta);

            for (int si = 0; si < field.subFields.size(); ++si) {
                const auto &sub = field.subFields[si];
                auto *subItem = new QTreeWidgetItem(fieldItem);
                subItem->setText(0, QString("%1: %2").arg(sub.name, sub.displayValue));

                QVariantList subMeta;
                subMeta << li << fi;
                subItem->setData(0, Qt::UserRole, subMeta);

                subItem->setForeground(0, QColor(tc.overlay));
            }
        }
    }

    if (packet->pid > 0) {
        auto *procItem = new QTreeWidgetItem(this);
        procItem->setText(0, QString("Process: %1 (PID %2)")
            .arg(packet->processName.isEmpty() ? "Unknown" : packet->processName)
            .arg(packet->pid));
        QFont f = procItem->font(0);
        f.setBold(true);
        procItem->setFont(0, f);
        procItem->setForeground(0, QColor(tc.teal));
    }

    displayStreamInfo();
}

void ProtocolTreeWidget::displayStreamInfo()
{
    if (!m_currentPacket || m_currentStoreIndex < 0 || !m_streamInfoResolver)
        return;

    StreamInfo info = m_streamInfoResolver(m_currentStoreIndex, *m_currentPacket);
    if (info.streamIndex < 0) return;

    auto tc = AppSettings::currentColors();

    m_streamRoot = new QTreeWidgetItem(this);
    m_streamRoot->setText(0, QString("\u25BC Stream \u2014 %1 #%2 (%3 packets)")
        .arg(info.protoName).arg(info.streamIndex).arg(info.totalPackets));
    QFont f = m_streamRoot->font(0);
    f.setBold(true);
    m_streamRoot->setFont(0, f);
    m_streamRoot->setForeground(0, QColor(tc.sky));
    m_streamRoot->setExpanded(true);

    auto *endpointItem = new QTreeWidgetItem(m_streamRoot);
    endpointItem->setText(0, QString("Endpoint: %1 \u2194 %2").arg(info.endpointA, info.endpointB));
    endpointItem->setForeground(0, QColor(tc.subtext));

    static constexpr int kMaxDisplayedPackets = 200;
    int displayed = 0;

    for (const auto &entry : info.packets) {
        if (displayed >= kMaxDisplayedPackets) {
            auto *moreItem = new QTreeWidgetItem(m_streamRoot);
            moreItem->setText(0, QString("... and %1 more")
                .arg(info.packets.size() - kMaxDisplayedPackets));
            moreItem->setForeground(0, QColor(tc.overlay));
            break;
        }

        bool isCurrent = (entry.storeIndex == m_currentStoreIndex);
        auto *item = new QTreeWidgetItem(m_streamRoot);
        item->setText(0, QString("PKT-%1  [%2]%3")
            .arg(entry.packetId, 5, 10, QChar('0'))
            .arg(entry.protocol)
            .arg(isCurrent ? QStringLiteral("  \u25C0") : QString()));

        item->setForeground(0, isCurrent ? QColor(tc.green) : QColor(tc.accent));

        QVariantList meta;
        meta << -1 << -1 << entry.storeIndex;
        item->setData(0, Qt::UserRole, meta);

        ++displayed;
    }
}

void ProtocolTreeWidget::onItemClicked(QTreeWidgetItem *item, int) {
    if (!m_currentPacket) return;
    QVariantList meta = item->data(0, Qt::UserRole).toList();
    if (meta.size() < 2) return;

    int layerIdx = meta[0].toInt();
    int fieldIdx = meta[1].toInt();
    if (layerIdx < 0 || layerIdx >= static_cast<int>(m_currentPacket->layers.size())) return;

    auto fieldList = m_currentPacket->layers[layerIdx]->fields();
    if (fieldIdx < 0 || fieldIdx >= fieldList.size()) return;

    const auto &field = fieldList[fieldIdx];
    emit fieldSelected(field.byteOffset, field.byteLength);
}

void ProtocolTreeWidget::onItemDoubleClicked(QTreeWidgetItem *item, int) {
    if (!m_currentPacket) return;

    QVariantList meta = item->data(0, Qt::UserRole).toList();
    if (meta.size() < 2) return;

    int layerIdx = meta[0].toInt();
    int fieldIdx = meta[1].toInt();

    if (meta.size() >= 3 && layerIdx == -1 && fieldIdx == -1) {
        int storeIndex = meta[2].toInt();
        emit linkNavigateRequested(storeIndex);
        return;
    }

    if (layerIdx < 0 || layerIdx >= static_cast<int>(m_currentPacket->layers.size())) return;

    auto fieldList = m_currentPacket->layers[layerIdx]->fields();
    if (fieldIdx < 0 || fieldIdx >= fieldList.size()) return;

    emit editFieldRequested(m_currentPacket, layerIdx, fieldIdx);
}

void ProtocolTreeWidget::updateArrow(QTreeWidgetItem *item, bool expanded)
{
    QString text = item->text(0);
    if (expanded)
        text.replace(0, 1, QStringLiteral("\u25BC"));
    else
        text.replace(0, 1, QStringLiteral("\u25B6"));
    item->setText(0, text);
}
