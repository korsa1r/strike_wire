#include "PacketTimelineWidget.h"
#include "ProtocolColors.h"
#include "settings/AppSettings.h"

#include <algorithm>
#include <QPainter>
#include <QPainterPath>
#include <QMouseEvent>
#include <QScrollBar>
#include <QToolTip>

PacketTimelineWidget::PacketTimelineWidget(PacketStore *store, QWidget *parent)
    : QAbstractScrollArea(parent), m_store(store)
{
    viewport()->setMouseTracking(true);
    viewport()->setAttribute(Qt::WA_Hover);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    refreshThemeColors();
    connect(&AppSettings::instance(), &AppSettings::settingsChanged,
            this, [this] { refreshThemeColors(); invalidateAllDisplayCache(); });

    m_animTick = new QTimer(this);
    m_animTick->setInterval(33);
    connect(m_animTick, &QTimer::timeout, this, [this] {
        if (m_animTimer.elapsed() >= kAnimDurationMs) {
            m_animTick->stop();
            m_animStartRow = -1;
            m_animRunning = false;
            viewport()->update();
            return;
        }
        viewport()->update();
    });
}

void PacketTimelineWidget::refreshThemeColors() {
    auto tc = AppSettings::currentColors();
    auto &s = AppSettings::instance();

    m_bgBase = QColor(tc.base);
    m_bgDark = QColor(tc.mantle);
    m_borderColor = QColor(tc.surface1);
    m_textColor = QColor(tc.text);
    m_timestampColor = QColor(tc.overlay);
    m_processColor = QColor(tc.subtext);
    m_processTextColor = QColor(tc.subtext);
    m_arrowColor = QColor(tc.subtext);
    m_barTextColor = QColor(tc.base);

    m_selBorderColor = QColor(tc.accent);
    m_selectionBg = QColor(tc.accent);
    m_selectionBg.setAlpha(40);
    m_multiSelBar = QColor(tc.mauve);
    m_multiSelBg = QColor(tc.mauve);
    m_multiSelBg.setAlpha(30);
    m_hoverBg = QColor(tc.surface2);
    m_hoverBg.setAlpha(60);
    m_searchBar = QColor(tc.yellow);
    m_searchBg = QColor(tc.yellow);
    m_searchBg.setAlpha(25);

    m_outboundArrow = QColor(tc.green);
    m_inboundArrow = QColor(tc.accent);
    m_shieldColor = QColor(tc.pink);
    m_lockColor = QColor(tc.green);

    m_borderPen = QPen(m_borderColor, 1);
    QColor borderAlpha = m_borderColor;
    borderAlpha.setAlpha(80);
    m_borderAlphaPen = QPen(borderAlpha, 1);
    QColor borderAlpha2 = m_borderColor;
    borderAlpha2.setAlpha(100);
    m_borderAlpha2Pen = QPen(borderAlpha2, 1);

    QString monoFamily = s.monoFontFamily;
    m_tsFont = QFont(monoFamily, 8);
    m_labelFont = QFont(monoFamily, 9);
    m_barFont = QFont(monoFamily, 8);
    m_processFont = QFont(monoFamily, 9);
    m_headerFont = QFont(s.uiFontFamily.isEmpty() ? QStringLiteral("Segoe UI") : s.uiFontFamily, 9);
    m_fontsCached = false;

    for (auto &group : m_groups)
        group.color = ::protocolColor(group.protocol);
}

QString PacketTimelineWidget::processGroupKey(const Packet &pkt) const {
    if (pkt.processName.isEmpty())
        return QStringLiteral("unknown:0");
    return pkt.processName.toLower() + QStringLiteral(":") + QString::number(pkt.pid);
}

void PacketTimelineWidget::addPacketToGroups(int storeIndex, const Packet &pkt) {
    const QString &proto = pkt.protocol;

    int gIdx;
    auto pit = m_protoLookup.find(proto);
    if (pit != m_protoLookup.end()) {
        gIdx = pit.value();
    } else {
        gIdx = m_groups.size();
        ProtocolGroup pg;
        pg.protocol = proto;
        pg.color = protocolColor(proto);
        m_groups.append(pg);
        m_protoLookup.insert(proto, gIdx);
    }

    auto &group = m_groups[gIdx];
    group.totalPackets++;

    QString pKey = processGroupKey(pkt);
    int pIdx;
    auto cit = group.processLookup.find(pKey);
    if (cit != group.processLookup.end()) {
        pIdx = cit.value();
    } else {
        pIdx = group.processes.size();
        ProcessGroup pg;
        pg.key = pKey;
        pg.processName = pkt.processName;
        pg.pid = pkt.pid;
        if (pkt.processName.isEmpty())
            pg.label = QStringLiteral("Unknown");
        else
            pg.label = QString("%1 (%2)").arg(pkt.processName).arg(pkt.pid);
        group.processes.append(pg);
        group.processLookup.insert(pKey, pIdx);
    }

    group.processes[pIdx].packetIndices.append(storeIndex);
}

void PacketTimelineWidget::rebuildVirtualRows() {
    m_rows.clear();
    m_protoHeadersAdded.clear();
    m_processHeadersAdded.clear();
    m_processPacketRowCounts.clear();

    int estimate = m_groups.size();
    for (const auto &group : m_groups) {
        estimate += group.processes.size();
        if (group.expanded) {
            for (const auto &proc : group.processes) {
                estimate += 1;
                if (proc.expanded)
                    estimate += proc.packetIndices.size();
            }
        }
    }
    m_rows.reserve(estimate);

    for (int g = 0; g < m_groups.size(); ++g) {
        const auto &group = m_groups[g];
        if (group.totalPackets == 0) continue;

        VirtualRow protoRow;
        protoRow.type = RowType::ProtocolHeader;
        protoRow.groupIdx = g;
        m_rows.append(protoRow);
        m_protoHeadersAdded.insert(g);

        if (!group.expanded) continue;

        for (int p = 0; p < group.processes.size(); ++p) {
            const auto &proc = group.processes[p];
            if (proc.packetIndices.isEmpty()) continue;

            quint64 procKey = (quint64(g) << 32) | quint64(p);

            VirtualRow procRow;
            procRow.type = RowType::ProcessHeader;
            procRow.groupIdx = g;
            procRow.processIdx = p;
            m_rows.append(procRow);
            m_processHeadersAdded.insert(procKey);

            if (!proc.expanded) continue;

            for (int si : proc.packetIndices) {
                VirtualRow pktRow;
                pktRow.type = RowType::Packet;
                pktRow.groupIdx = g;
                pktRow.processIdx = p;
                pktRow.storeIdx = si;
                m_rows.append(pktRow);
            }
            m_processPacketRowCounts[procKey] = proc.packetIndices.size();
        }
    }

    m_selectedRow = -1;
    if (m_selectedStoreIdx >= 0) {
        for (int i = 0; i < m_rows.size(); ++i) {
            if (m_rows[i].type == RowType::Packet && m_rows[i].storeIdx == m_selectedStoreIdx) {
                m_selectedRow = i;
                break;
            }
        }
    }
    m_rowsDirty = false;
}

void PacketTimelineWidget::appendNewVirtualRows() {
    for (int g = 0; g < m_groups.size(); ++g) {
        const auto &group = m_groups[g];
        if (group.totalPackets == 0) continue;

        if (!m_protoHeadersAdded.contains(g)) {
            m_rowsDirty = true;
            rebuildVirtualRows();
            return;
        }

        if (!group.expanded) continue;

        for (int p = 0; p < group.processes.size(); ++p) {
            const auto &proc = group.processes[p];
            if (proc.packetIndices.isEmpty()) continue;

            quint64 procKey = (quint64(g) << 32) | quint64(p);

            if (!m_processHeadersAdded.contains(procKey)) {
                VirtualRow procRow;
                procRow.type = RowType::ProcessHeader;
                procRow.groupIdx = g;
                procRow.processIdx = p;
                m_rows.append(procRow);
                m_processHeadersAdded.insert(procKey);

                if (proc.expanded) {
                    for (int si : proc.packetIndices) {
                        VirtualRow pktRow;
                        pktRow.type = RowType::Packet;
                        pktRow.groupIdx = g;
                        pktRow.processIdx = p;
                        pktRow.storeIdx = si;
                        m_rows.append(pktRow);
                    }
                    m_processPacketRowCounts[procKey] = proc.packetIndices.size();
                }
                continue;
            }

            if (!proc.expanded) continue;

            int alreadyAdded = m_processPacketRowCounts.value(procKey, 0);
            for (int i = alreadyAdded; i < proc.packetIndices.size(); ++i) {
                VirtualRow pktRow;
                pktRow.type = RowType::Packet;
                pktRow.groupIdx = g;
                pktRow.processIdx = p;
                pktRow.storeIdx = proc.packetIndices[i];
                m_rows.append(pktRow);
            }
            m_processPacketRowCounts[procKey] = proc.packetIndices.size();
        }
    }
}

void PacketTimelineWidget::refresh() {
    int currentDropped = m_store->droppedCount();
    int currentCount = m_store->count();

    if (currentDropped != m_lastKnownDropped) {
        rebuildFullIndex();
        return;
    }

    if (currentCount == m_lastKnownStoreCount)
        return;

    int oldRowCount = m_rows.size();
    bool changed = false;
    auto batch = m_store->readRange(m_lastKnownStoreCount, currentCount);
    for (int i = 0; i < static_cast<int>(batch.size()); ++i) {
        const auto &pkt = batch[i];
        if (pkt) {
            addPacketToGroups(m_lastKnownStoreCount + i, *pkt);
            changed = true;
            if (pkt->length() > m_maxPacketSize)
                m_maxPacketSize = pkt->length();
        }
    }
    m_lastKnownStoreCount = currentCount;
    m_lastKnownDropped = currentDropped;

    if (changed) {
        rebuildVirtualRows();

        if (m_rows.size() > oldRowCount) {
            m_animStartRow = oldRowCount;
            m_animTimer.restart();
            if (!m_animRunning) {
                m_animTick->start();
                m_animRunning = true;
            }
        }

        updateScrollBar();

        if (m_autoScroll)
            verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    }
}

void PacketTimelineWidget::rebuildFullIndex() {
    m_groups.clear();
    m_protoLookup.clear();
    m_rows.clear();
    m_displayCache.clear();
    m_maxPacketSize = 1;
    m_rowsDirty = true;

    int count = m_store->count();
    auto all = m_store->readRange(0, count);
    for (int i = 0; i < static_cast<int>(all.size()); ++i) {
        const auto &pkt = all[i];
        if (pkt) {
            addPacketToGroups(i, *pkt);
            if (pkt->length() > m_maxPacketSize)
                m_maxPacketSize = pkt->length();
        }
    }

    m_lastKnownStoreCount = count;
    m_lastKnownDropped = m_store->droppedCount();
    m_animStartRow = -1;

    rebuildVirtualRows();
    updateScrollBar();
    viewport()->update();
}

std::shared_ptr<Packet> PacketTimelineWidget::selectedPacket() const {
    if (m_selectedRow < 0 || m_selectedRow >= m_rows.size())
        return nullptr;
    const auto &row = m_rows[m_selectedRow];
    if (row.type != RowType::Packet) return nullptr;
    return m_store->packetAt(row.storeIdx);
}

bool PacketTimelineWidget::isInterceptedSelected() const {
    auto pkt = selectedPacket();
    return pkt && pkt->isIntercepted;
}

void PacketTimelineWidget::invalidateDisplayCache(int storeIndex) {
    m_displayCache.remove(storeIndex);
}

void PacketTimelineWidget::invalidateAllDisplayCache() {
    m_displayCache.clear();
    viewport()->update();
}

int PacketTimelineWidget::selectedStoreIndex() const {
    if (m_selectedRow < 0 || m_selectedRow >= m_rows.size())
        return -1;
    const auto &row = m_rows[m_selectedRow];
    if (row.type != RowType::Packet) return -1;
    return row.storeIdx;
}

QVector<int> PacketTimelineWidget::selectedStoreIndices() const {
    QVector<int> indices(m_selectedStoreIndices.begin(), m_selectedStoreIndices.end());
    std::sort(indices.begin(), indices.end());
    return indices;
}

void PacketTimelineWidget::clear() {
    m_groups.clear();
    m_protoLookup.clear();
    m_rows.clear();
    m_protoHeadersAdded.clear();
    m_processHeadersAdded.clear();
    m_processPacketRowCounts.clear();
    m_displayCache.clear();
    m_searchHighlight.clear();
    m_lastKnownStoreCount = 0;
    m_lastKnownDropped = 0;
    m_maxPacketSize = 1;
    m_selectedRow = -1;
    m_selectedStoreIdx = -1;
    m_hoverRow = -1;
    m_animStartRow = -1;
    m_animTick->stop();
    updateScrollBar();
    viewport()->update();
}

void PacketTimelineWidget::scrollToFirst() {
    if (m_rows.isEmpty()) return;
    verticalScrollBar()->setValue(0);
    viewport()->update();
}

void PacketTimelineWidget::scrollToLast() {
    if (m_rows.isEmpty()) return;
    verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    viewport()->update();
}

void PacketTimelineWidget::setAutoScroll(bool on) {
    if (m_autoScroll == on) return;
    m_autoScroll = on;
    if (on)
        verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    emit autoScrollChanged(on);
    viewport()->update();
}

void PacketTimelineWidget::setSearchHighlight(const QVector<int> &storeIndices) {
    m_searchHighlight.clear();
    for (int idx : storeIndices)
        m_searchHighlight.insert(idx);
    viewport()->update();
}

void PacketTimelineWidget::clearSearchHighlight() {
    m_searchHighlight.clear();
    viewport()->update();
}

void PacketTimelineWidget::expandToStoreIndex(int storeIndex) {
    for (int g = 0; g < m_groups.size(); ++g) {
        auto &group = m_groups[g];
        for (int p = 0; p < group.processes.size(); ++p) {
            auto &proc = group.processes[p];
            if (proc.packetIndices.contains(storeIndex)) {
                group.expanded = true;
                proc.expanded = true;
                return;
            }
        }
    }
}

void PacketTimelineWidget::scrollToStoreIndex(int storeIndex) {
    expandToStoreIndex(storeIndex);
    rebuildVirtualRows();
    updateScrollBar();

    for (int i = 0; i < m_rows.size(); ++i) {
        if (m_rows[i].type == RowType::Packet && m_rows[i].storeIdx == storeIndex) {
            m_selectedRow = i;
            m_selectedStoreIdx = storeIndex;

            int targetY = i * kRowHeight - viewport()->height() / 2 + kRowHeight / 2;
            verticalScrollBar()->setValue(qBound(0, targetY, verticalScrollBar()->maximum()));

            viewport()->update();
            auto pkt = m_store->packetAt(storeIndex);
            if (pkt) emit packetSelected(pkt);
            return;
        }
    }
}

void PacketTimelineWidget::updateScrollBar() {
    int totalHeight = m_rows.size() * kRowHeight;
    int pageHeight = viewport()->height();
    verticalScrollBar()->setRange(0, qMax(0, totalHeight - pageHeight));
    verticalScrollBar()->setPageStep(pageHeight);
    verticalScrollBar()->setSingleStep(kRowHeight);
}

int PacketTimelineWidget::rowAtPos(const QPoint &pos) const {
    int scrollY = verticalScrollBar()->value();
    int row = (pos.y() + scrollY) / kRowHeight;
    if (row < 0 || row >= m_rows.size())
        return -1;
    return row;
}

QColor PacketTimelineWidget::protocolColor(const QString &protocol) const {
    return ::protocolColor(protocol);
}

QString PacketTimelineWidget::protocolAbbrev(const QString &protocol) const {
    return protocol.toUpper().left(5);
}

const PacketTimelineWidget::DisplayCache &
PacketTimelineWidget::getDisplayCache(int storeIndex, const Packet &pkt) {
    auto it = m_displayCache.find(storeIndex);
    if (it != m_displayCache.end())
        return *it;

    DisplayCache dc;
    dc.timestamp = pkt.timestamp.toString("hh:mm:ss.zzz");
    dc.label = QString("PKT-%1").arg(pkt.index, 5, 10, QChar('0'));
    if (!pkt.processName.isEmpty())
        dc.process = QString("%1 (%2)").arg(pkt.processName).arg(pkt.pid);
    dc.barText = QString("%1  %2B").arg(protocolAbbrev(pkt.protocol)).arg(pkt.length());
    dc.barColor = protocolColor(pkt.protocol);
    dc.outbound = pkt.outbound;
    dc.decrypted = pkt.isDecrypted;
    dc.intercepted = pkt.isIntercepted;
    return *m_displayCache.insert(storeIndex, dc);
}

void PacketTimelineWidget::paintEvent(QPaintEvent *) {
    QPainter p(viewport());
    p.setRenderHint(QPainter::Antialiasing, false);

    const int vpWidth = viewport()->width();
    const int vpHeight = viewport()->height();
    const int scrollY = verticalScrollBar()->value();
    const int totalRows = m_rows.size();

    p.fillRect(viewport()->rect(), m_bgBase);

    if (totalRows == 0) {
        p.setPen(m_timestampColor);
        p.setFont(QFont(m_headerFont.family(), 11));
        p.drawText(viewport()->rect(), Qt::AlignCenter, "No packets captured");
        return;
    }

    int firstRow = scrollY / kRowHeight;
    int lastRow = qMin((scrollY + vpHeight) / kRowHeight + 1, totalRows - 1);

    if (!m_fontsCached) {
        m_barFont.setBold(true);
        m_headerFont.setBold(true);
        m_fontsCached = true;
    }

    const QColor &kBgDark = m_bgDark;
    const QColor &kTextColor = m_textColor;
    const QColor &kArrowColor = m_arrowColor;
    const QColor &kProcessArrowColor = m_processColor;
    const QColor &kProcessTextColor = m_processTextColor;
    const QColor &kTimestampColor = m_timestampColor;
    const QColor &kProcessColor = m_processColor;
    const QColor &kBarTextColor = m_barTextColor;
    const QColor &kSelectionBg = m_selectionBg;
    const QColor &kMultiSelBg = m_multiSelBg;
    const QColor &kMultiSelBar = m_multiSelBar;
    const QColor &kHoverBg = m_hoverBg;
    const QColor &kSearchBg = m_searchBg;
    const QColor &kSearchBar = m_searchBar;
    const QColor &kSelBorderColor = m_selBorderColor;
    const QPen &kBorderPen = m_borderPen;
    const QPen &kBorderAlphaPen = m_borderAlphaPen;
    const QPen &kBorderAlpha2Pen = m_borderAlpha2Pen;

    QFontMetrics tsFm(m_tsFont);
    QFontMetrics labelFm(m_labelFont);
    QFontMetrics barFm(m_barFont);

    for (int row = firstRow; row <= lastRow; ++row) {
        const auto &vr = m_rows[row];
        int y = row * kRowHeight - scrollY;

        if (m_animStartRow >= 0 && row >= m_animStartRow) {
            double opacity = qBound(0.0, static_cast<double>(m_animTimer.elapsed()) / kAnimDurationMs, 1.0);
            p.setOpacity(opacity);
        }

        if (vr.type == RowType::ProtocolHeader) {
            {
                const auto &group = m_groups[vr.groupIdx];

                p.fillRect(0, y, vpWidth, kRowHeight, kBgDark);
                p.setPen(kBorderPen);
                p.drawLine(0, y + kRowHeight - 1, vpWidth, y + kRowHeight - 1);

                p.setRenderHint(QPainter::Antialiasing, true);
                int arrowX = 6;
                int arrowCY = y + kRowHeight / 2;
                p.setPen(Qt::NoPen);
                p.setBrush(kArrowColor);
                if (group.expanded) {
                    QPolygonF tri;
                    tri << QPointF(arrowX, arrowCY - 3)
                        << QPointF(arrowX + kArrowSize, arrowCY - 3)
                        << QPointF(arrowX + kArrowSize / 2, arrowCY + 4);
                    p.drawPolygon(tri);
                } else {
                    QPolygonF tri;
                    tri << QPointF(arrowX, arrowCY - 5)
                        << QPointF(arrowX + 7, arrowCY)
                        << QPointF(arrowX, arrowCY + 5);
                    p.drawPolygon(tri);
                }

                int dotX = arrowX + kArrowSize + 8;
                p.setBrush(group.color);
                p.drawEllipse(QPointF(dotX + 4, arrowCY), 4, 4);
                p.setRenderHint(QPainter::Antialiasing, false);

                p.setFont(m_headerFont);
                p.setPen(kTextColor);
                QString headerText = QString("%1  (%2 packets)")
                                         .arg(group.protocol).arg(group.totalPackets);
                p.drawText(QRect(dotX + 14, y, vpWidth - dotX - 20, kRowHeight),
                           Qt::AlignVCenter | Qt::AlignLeft, headerText);
            }

        } else if (vr.type == RowType::ProcessHeader) {
            const auto &group = m_groups[vr.groupIdx];
            const auto &proc = group.processes[vr.processIdx];

            p.fillRect(0, y, vpWidth, kRowHeight, m_bgDark);
            p.fillRect(0, y, 3, kRowHeight, group.color);
            p.setPen(kBorderAlphaPen);
            p.drawLine(0, y + kRowHeight - 1, vpWidth, y + kRowHeight - 1);

            p.setRenderHint(QPainter::Antialiasing, true);
            int arrowX = kIndent + 6;
            int arrowCY = y + kRowHeight / 2;
            p.setPen(Qt::NoPen);
            p.setBrush(kProcessArrowColor);
            if (proc.expanded) {
                QPolygonF tri;
                tri << QPointF(arrowX, arrowCY - 3)
                    << QPointF(arrowX + kArrowSize, arrowCY - 3)
                    << QPointF(arrowX + kArrowSize / 2, arrowCY + 4);
                p.drawPolygon(tri);
            } else {
                QPolygonF tri;
                tri << QPointF(arrowX, arrowCY - 5)
                    << QPointF(arrowX + 7, arrowCY)
                    << QPointF(arrowX, arrowCY + 5);
                p.drawPolygon(tri);
            }
            p.setRenderHint(QPainter::Antialiasing, false);

            p.setFont(m_processFont);
            p.setPen(kProcessTextColor);
            int textX = arrowX + kArrowSize + 8;
            QString procText = QString("%1 \u2014 %2 packets")
                                   .arg(proc.label).arg(proc.packetIndices.size());
            p.drawText(QRect(textX, y, vpWidth - textX - 8, kRowHeight),
                       Qt::AlignVCenter | Qt::AlignLeft, procText);

        } else {
            auto pkt = m_store->packetAt(vr.storeIdx);
            if (!pkt) continue;

            const auto &dc = getDisplayCache(vr.storeIdx, *pkt);
            int indent = kIndent * 2;

            bool isSelected = (row == m_selectedRow);
            bool isMultiSelected = m_selectedStoreIndices.contains(vr.storeIdx);
            bool isHovered = (row == m_hoverRow);
            bool isHighlighted = m_searchHighlight.contains(vr.storeIdx);

            if (isSelected) {
                p.fillRect(0, y, vpWidth, kRowHeight, kSelectionBg);
            } else if (isMultiSelected) {
                p.fillRect(0, y, vpWidth, kRowHeight, kMultiSelBg);
                p.fillRect(vpWidth - 3, y, 3, kRowHeight, kMultiSelBar);
            } else if (isHovered) {
                p.fillRect(0, y, vpWidth, kRowHeight, kHoverBg);
            }

            if (isHighlighted) {
                p.fillRect(0, y, vpWidth, kRowHeight, kSearchBg);
                p.fillRect(0, y, 3, kRowHeight, kSearchBar);
            }

            p.setPen(kBorderAlpha2Pen);
            p.drawLine(0, y + kRowHeight - 1, vpWidth, y + kRowHeight - 1);

            p.setPen(kBorderPen);
            p.drawLine(indent + kTimestampWidth, y, indent + kTimestampWidth, y + kRowHeight);
            p.drawLine(indent + kTimestampWidth + kLabelWidth, y,
                       indent + kTimestampWidth + kLabelWidth, y + kRowHeight);
            p.drawLine(indent + kTimestampWidth + kLabelWidth + kProcessWidth, y,
                       indent + kTimestampWidth + kLabelWidth + kProcessWidth, y + kRowHeight);

            {
                const QColor &kOutboundArrow = m_outboundArrow;
                const QColor &kInboundArrow = m_inboundArrow;
                int arrowCX = indent - 10;
                int arrowCY = y + kRowHeight / 2;
                p.setRenderHint(QPainter::Antialiasing, true);
                p.setPen(Qt::NoPen);
                if (dc.outbound) {
                    p.setBrush(kOutboundArrow);
                    QPolygonF tri;
                    tri << QPointF(arrowCX - 3, arrowCY + 3)
                        << QPointF(arrowCX + 3, arrowCY + 3)
                        << QPointF(arrowCX, arrowCY - 4);
                    p.drawPolygon(tri);
                } else {
                    p.setBrush(kInboundArrow);
                    QPolygonF tri;
                    tri << QPointF(arrowCX - 3, arrowCY - 3)
                        << QPointF(arrowCX + 3, arrowCY - 3)
                        << QPointF(arrowCX, arrowCY + 4);
                    p.drawPolygon(tri);
                }
                p.setRenderHint(QPainter::Antialiasing, false);
            }

            p.setFont(m_tsFont);
            p.setPen(kTimestampColor);
            p.drawText(QRect(indent + 4, y, kTimestampWidth - 8, kRowHeight),
                       Qt::AlignVCenter | Qt::AlignRight, dc.timestamp);

            p.setFont(m_labelFont);
            p.setPen(kProcessTextColor);
            int labelX = indent + kTimestampWidth + 6;
            QRect labelRect(labelX, y, kLabelWidth - 12, kRowHeight);
            p.drawText(labelRect, Qt::AlignVCenter | Qt::AlignLeft,
                       labelFm.elidedText(dc.label, Qt::ElideRight, labelRect.width()));

            if (!dc.process.isEmpty()) {
                p.setFont(m_tsFont);
                p.setPen(kProcessColor);
                QRect procRect(indent + kTimestampWidth + kLabelWidth + 6, y,
                               kProcessWidth - 12, kRowHeight);
                p.drawText(procRect, Qt::AlignVCenter | Qt::AlignLeft,
                           tsFm.elidedText(dc.process, Qt::ElideRight, procRect.width()));
            }

            if (dc.intercepted) {
                const QColor &kShieldColor = m_shieldColor;
                int shX = indent + kTimestampWidth + kLabelWidth + kProcessWidth - 2;
                int shCY = y + kRowHeight / 2;
                p.setRenderHint(QPainter::Antialiasing, true);
                p.setPen(QPen(kShieldColor, 1.5));
                p.setBrush(Qt::NoBrush);
                QPainterPath shield;
                shield.moveTo(shX + 4, shCY - 6);
                shield.lineTo(shX, shCY - 3);
                shield.lineTo(shX, shCY + 2);
                shield.quadTo(shX + 4, shCY + 7, shX + 4, shCY + 7);
                shield.quadTo(shX + 8, shCY + 2, shX + 8, shCY + 2);
                shield.lineTo(shX + 8, shCY - 3);
                shield.closeSubpath();
                p.drawPath(shield);
                p.setRenderHint(QPainter::Antialiasing, false);
            } else if (dc.decrypted) {
                const QColor &kLockColor = m_lockColor;
                int lockX = indent + kTimestampWidth + kLabelWidth + kProcessWidth - 2;
                int lockCY = y + kRowHeight / 2;
                p.setRenderHint(QPainter::Antialiasing, true);
                p.setPen(QPen(kLockColor, 1.5));
                p.setBrush(Qt::NoBrush);
                p.drawRoundedRect(lockX, lockCY - 1, 8, 7, 1, 1);
                p.drawArc(lockX + 1, lockCY - 7, 6, 8, 30 * 16, 150 * 16);
                p.setRenderHint(QPainter::Antialiasing, false);
            }

            int barAreaLeft = indent + kTimestampWidth + kLabelWidth + kProcessWidth + kBarLeftPad;
            int barAreaWidth = vpWidth - barAreaLeft - kBarRightPad;
            if (barAreaWidth < 20) barAreaWidth = 20;

            const QColor &barColor = dc.barColor;
            double ratio = static_cast<double>(pkt->length()) / m_maxPacketSize;
            int barW = qMax(kMinBarWidth, static_cast<int>(ratio * barAreaWidth));
            int barY = y + (kRowHeight - kBarHeight) / 2;

            p.setRenderHint(QPainter::Antialiasing, true);

            QColor shadow = barColor.darker(200);
            shadow.setAlpha(40);
            p.setPen(Qt::NoPen);
            p.setBrush(shadow);
            p.drawRoundedRect(QRectF(barAreaLeft + 1, barY + 1, barW, kBarHeight), 3, 3);

            QLinearGradient grad(0, barY, 0, barY + kBarHeight);
            grad.setColorAt(0, barColor.lighter(115));
            grad.setColorAt(1, barColor);
            p.setBrush(grad);

            if (isSelected) {
                p.setPen(QPen(kSelBorderColor, 1.5));
            } else {
                p.setPen(Qt::NoPen);
            }
            p.drawRoundedRect(QRectF(barAreaLeft, barY, barW, kBarHeight), 3, 3);

            p.setRenderHint(QPainter::Antialiasing, false);

            if (barW > 40) {
                p.setFont(m_barFont);
                p.setPen(kBarTextColor);
                p.drawText(QRectF(barAreaLeft + 4, barY, barW - 8, kBarHeight),
                           Qt::AlignVCenter | Qt::AlignLeft,
                           barFm.elidedText(dc.barText, Qt::ElideRight, barW - 8));
            }
        }

        if (m_animStartRow >= 0 && row >= m_animStartRow)
            p.setOpacity(1.0);
    }

    QScrollBar *sb = verticalScrollBar();
    bool atBottom = sb->maximum() <= 0 || sb->value() >= sb->maximum() - kRowHeight;
    if (!m_autoScroll && totalRows > 0 && !atBottom) {
        p.setRenderHint(QPainter::Antialiasing, true);
        p.setOpacity(0.9);
        int btnW = 80, btnH = 26;
        int btnX = vpWidth - btnW - 12;
        int btnY = vpHeight - btnH - 12;
        m_followBtnRect = QRect(btnX, btnY, btnW, btnH);

        p.setPen(Qt::NoPen);
        p.setBrush(kSelBorderColor);
        p.drawRoundedRect(m_followBtnRect, 6, 6);

        p.setPen(kBarTextColor);
        QFont btnFont(m_headerFont);
        btnFont.setBold(true);
        p.setFont(btnFont);
        p.drawText(m_followBtnRect, Qt::AlignCenter, "\u25BC Follow");
        p.setOpacity(1.0);
    } else {
        m_followBtnRect = QRect();
    }
}

void PacketTimelineWidget::mousePressEvent(QMouseEvent *event) {
    if (event->button() != Qt::LeftButton) return;

    if (!m_followBtnRect.isNull() && m_followBtnRect.contains(event->pos())) {
        setAutoScroll(true);
        return;
    }

    int row = rowAtPos(event->pos());
    if (row < 0 || row >= m_rows.size()) return;

    const auto &vr = m_rows[row];

    if (vr.type == RowType::ProtocolHeader) {
        m_groups[vr.groupIdx].expanded = !m_groups[vr.groupIdx].expanded;
        m_rowsDirty = true;
        rebuildVirtualRows();
        updateScrollBar();
        viewport()->update();
        return;
    }

    if (vr.type == RowType::ProcessHeader) {
        auto &proc = m_groups[vr.groupIdx].processes[vr.processIdx];
        proc.expanded = !proc.expanded;
        m_rowsDirty = true;
        rebuildVirtualRows();
        updateScrollBar();
        viewport()->update();
        return;
    }

    bool ctrlHeld = event->modifiers() & Qt::ControlModifier;
    bool shiftHeld = event->modifiers() & Qt::ShiftModifier;

    if (ctrlHeld) {
        if (m_selectedStoreIndices.contains(vr.storeIdx))
            m_selectedStoreIndices.remove(vr.storeIdx);
        else
            m_selectedStoreIndices.insert(vr.storeIdx);
        m_selectedRow = row;
        m_selectedStoreIdx = vr.storeIdx;
    } else if (shiftHeld && m_selectedRow >= 0) {
        int startRow = qMin(m_selectedRow, row);
        int endRow = qMax(m_selectedRow, row);
        for (int r = startRow; r <= endRow; ++r) {
            if (r >= 0 && r < m_rows.size() && m_rows[r].type == RowType::Packet)
                m_selectedStoreIndices.insert(m_rows[r].storeIdx);
        }
        m_selectedRow = row;
        m_selectedStoreIdx = vr.storeIdx;
    } else {
        m_selectedStoreIndices.clear();
        m_selectedRow = row;
        m_selectedStoreIdx = vr.storeIdx;
    }

    viewport()->update();
    auto pkt = selectedPacket();
    if (pkt) emit packetSelected(pkt);
    emit multiSelectionChanged(static_cast<int>(m_selectedStoreIndices.size()));
}

void PacketTimelineWidget::mouseMoveEvent(QMouseEvent *event) {
    int row = rowAtPos(event->pos());
    if (row != m_hoverRow) {
        int oldHover = m_hoverRow;
        m_hoverRow = row;

        if (m_animRunning) return;

        int scrollY = verticalScrollBar()->value();
        int vpW = viewport()->width();
        if (oldHover >= 0) {
            int y = oldHover * kRowHeight - scrollY;
            viewport()->update(QRect(0, y, vpW, kRowHeight));
        }
        if (row >= 0) {
            int y = row * kRowHeight - scrollY;
            viewport()->update(QRect(0, y, vpW, kRowHeight));
        }
    }
}

void PacketTimelineWidget::mouseDoubleClickEvent(QMouseEvent *event) {
    if (event->button() != Qt::LeftButton) return;
    int row = rowAtPos(event->pos());
    if (row < 0 || row >= m_rows.size()) return;
    const auto &vr = m_rows[row];
    if (vr.type != RowType::Packet) return;
    auto pkt = m_store->packetAt(vr.storeIdx);
    if (pkt) emit editPacketRequested(pkt);
}

void PacketTimelineWidget::mouseReleaseEvent(QMouseEvent *event) {
    QAbstractScrollArea::mouseReleaseEvent(event);
}

void PacketTimelineWidget::wheelEvent(QWheelEvent *event) {
    QScrollBar *sb = verticalScrollBar();
    int oldVal = sb->value();

    QAbstractScrollArea::wheelEvent(event);

    if (m_autoScroll && sb->value() < sb->maximum() - kRowHeight) {
        m_autoScroll = false;
        emit autoScrollChanged(false);
    }

    if (sb->value() != oldVal)
        viewport()->update();
}

void PacketTimelineWidget::resizeEvent(QResizeEvent *event) {
    QAbstractScrollArea::resizeEvent(event);
    updateScrollBar();
}

bool PacketTimelineWidget::event(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        auto *he = static_cast<QHelpEvent *>(event);
        int row = rowAtPos(he->pos());
        if (row >= 0 && row < m_rows.size() && m_rows[row].type == RowType::Packet) {
            const auto &vrow = m_rows[row];
            auto pkt = m_store->packetAt(vrow.storeIdx);
            if (pkt) {
                QString tip = QString(
                    "<b>%1</b><br>"
                    "Source: %2:%3<br>"
                    "Dest: %4:%5<br>"
                    "Length: %6 bytes<br>"
                    "Time: %7"
                ).arg(pkt->protocol)
                 .arg(pkt->srcIp).arg(pkt->srcPort)
                 .arg(pkt->dstIp).arg(pkt->dstPort)
                 .arg(pkt->length())
                 .arg(pkt->timestamp.toString("hh:mm:ss.zzz"));
                QToolTip::showText(he->globalPos(), tip, viewport());
                return true;
            }
        }
        QToolTip::hideText();
        return true;
    }
    return QAbstractScrollArea::event(event);
}
