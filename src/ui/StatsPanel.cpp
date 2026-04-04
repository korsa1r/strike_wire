#include "StatsPanel.h"
#include "ProtocolColors.h"
#include "model/PacketStore.h"
#include "settings/AppSettings.h"

#include <QPainter>
#include <QPainterPath>
#include <QScrollBar>
#include <algorithm>

void StatsPanel::refreshColors() {
    auto tc = AppSettings::currentColors();
    m_bg       = QColor(tc.mantle);
    m_cardBg   = QColor(tc.base);
    m_border   = QColor(tc.surface0);
    m_text     = QColor(tc.text);
    m_subtext  = QColor(tc.subtext);
    m_dimText  = QColor(tc.surface2);
    m_green    = QColor(tc.green);
    m_red      = QColor(tc.red);
    m_yellow   = QColor(tc.yellow);
    m_blue     = QColor(tc.accent);
    m_mauve    = QColor(tc.mauve);
    m_peach    = QColor(tc.peach);
    m_teal     = QColor(tc.teal);
    m_pink     = QColor(tc.pink);
    m_flamingo = QColor(tc.flamingo);
    m_sky      = QColor(tc.sky);
    m_lavender = QColor(tc.lavender);
    m_gridLine = QColor(tc.surface0);
    m_chartFill = QColor(m_blue.red(), m_blue.green(), m_blue.blue(), 30);

    QPalette pal = palette();
    pal.setColor(QPalette::Window, m_bg);
    setPalette(pal);
}

StatsPanel::StatsPanel(PacketStore *store, QWidget *parent)
    : QWidget(parent), m_store(store) {

    setAutoFillBackground(true);
    refreshColors();
    connect(&AppSettings::instance(), &AppSettings::settingsChanged, this, [this]() {
        refreshColors();
        rebuildSortedProtocols();
        update();
    });

    m_sizeBuckets[0] = {0,     64,    0};
    m_sizeBuckets[1] = {65,    128,   0};
    m_sizeBuckets[2] = {129,   256,   0};
    m_sizeBuckets[3] = {257,   512,   0};
    m_sizeBuckets[4] = {513,   1024,  0};
    m_sizeBuckets[5] = {1025,  1500,  0};
    m_sizeBuckets[6] = {1501,  65535, 0};

    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(500);
    connect(m_refreshTimer, &QTimer::timeout, this, &StatsPanel::refresh);
    m_refreshTimer->start();
}

void StatsPanel::reset() {
    m_protocols.clear();
    m_srcHosts.clear();
    m_dstHosts.clear();
    m_dstPorts.clear();
    m_timeBuckets.clear();
    m_totalBytes = 0;
    m_totalPackets = 0;
    m_tcpCount = 0;
    m_udpCount = 0;
    m_icmpCount = 0;
    m_otherCount = 0;
    m_inboundCount = 0;
    m_outboundCount = 0;
    m_peakPps = 0;
    m_peakBps = 0;
    m_lastProcessed = 0;
    for (int i = 0; i < kSizeBucketCount; ++i)
        m_sizeBuckets[i].count = 0;
    m_sortedProtocols.clear();
    m_sortedTalkers.clear();
    m_sortedPorts.clear();
    update();
}

void StatsPanel::setTimeBucketSeconds(int seconds) {
    m_bucketSeconds = qBound(1, seconds, 60);
    m_timeBuckets.clear();
    m_peakPps = 0;
    m_peakBps = 0;
    m_lastProcessed = 0;
    recomputeAll();
    update();
}

void StatsPanel::refresh() {
    int count = m_store->count();
    if (count <= m_lastProcessed && count > 0) return;

    if (count < m_lastProcessed) {
        reset();
        return;
    }

    auto batch = m_store->readRange(m_lastProcessed, count);
    for (const auto &pkt : batch) {
        if (!pkt) continue;

        int len = pkt->length();
        m_totalBytes += len;
        m_totalPackets++;

        auto &protoStat = m_protocols[pkt->protocol];
        protoStat.packetCount++;
        protoStat.byteCount += len;

        if (!pkt->srcIp.isEmpty()) {
            auto &srcStat = m_srcHosts[pkt->srcIp];
            srcStat.packetCount++;
            srcStat.byteCount += len;
        }
        if (!pkt->dstIp.isEmpty()) {
            auto &dstStat = m_dstHosts[pkt->dstIp];
            dstStat.packetCount++;
            dstStat.byteCount += len;
        }

        if (pkt->dstPort > 0) {
            auto &portStat = m_dstPorts[pkt->dstPort];
            portStat.packetCount++;
            portStat.byteCount += len;
        }

        if (pkt->protocolFlags & Packet::kProtoTCP)       m_tcpCount++;
        else if (pkt->protocolFlags & Packet::kProtoUDP)   m_udpCount++;
        else if (pkt->protocolFlags & (Packet::kProtoICMP | Packet::kProtoICMPv6)) m_icmpCount++;
        else                                                m_otherCount++;

        if (pkt->outbound) m_outboundCount++;
        else               m_inboundCount++;

        for (int b = 0; b < kSizeBucketCount; ++b) {
            if (len >= m_sizeBuckets[b].rangeStart && len <= m_sizeBuckets[b].rangeEnd) {
                m_sizeBuckets[b].count++;
                break;
            }
        }

        qint64 tsMs = pkt->timestamp.toMSecsSinceEpoch();
        qint64 bucketMs = (tsMs / (m_bucketSeconds * 1000)) * (m_bucketSeconds * 1000);

        if (m_timeBuckets.empty() || m_timeBuckets.back().timestampMs != bucketMs) {
            m_timeBuckets.push_back({bucketMs, 1, static_cast<qint64>(len)});
        } else {
            m_timeBuckets.back().packets++;
            m_timeBuckets.back().bytes += len;
        }

        while (static_cast<int>(m_timeBuckets.size()) > kMaxTimeBuckets)
            m_timeBuckets.pop_front();
    }

    for (auto &bucket : m_timeBuckets) {
        if (bucket.packets > m_peakPps) m_peakPps = bucket.packets;
        if (bucket.bytes > m_peakBps)   m_peakBps = bucket.bytes;
    }

    m_lastProcessed = count;
    rebuildSortedProtocols();
    rebuildSortedTalkers();
    rebuildSortedPorts();
    update();
}

void StatsPanel::rebuildSortedProtocols() {
    m_sortedProtocols.clear();
    for (auto it = m_protocols.cbegin(); it != m_protocols.cend(); ++it)
        m_sortedProtocols.append({it.key(), it.value().packetCount, it.value().byteCount, protocolColor(it.key())});
    std::sort(m_sortedProtocols.begin(), m_sortedProtocols.end(),
              [](const SortedProtocolEntry &a, const SortedProtocolEntry &b) { return a.count > b.count; });
}

void StatsPanel::rebuildSortedTalkers() {
    QHash<QString, SortedTalkerEntry> merged;
    for (auto it = m_srcHosts.cbegin(); it != m_srcHosts.cend(); ++it) {
        auto &e = merged[it.key()];
        e.ip = it.key();
        e.packets += it.value().packetCount;
        e.bytes += it.value().byteCount;
    }
    for (auto it = m_dstHosts.cbegin(); it != m_dstHosts.cend(); ++it) {
        auto &e = merged[it.key()];
        e.ip = it.key();
        e.packets += it.value().packetCount;
        e.bytes += it.value().byteCount;
    }
    m_sortedTalkers.clear();
    for (auto it = merged.cbegin(); it != merged.cend(); ++it)
        m_sortedTalkers.append(it.value());
    std::sort(m_sortedTalkers.begin(), m_sortedTalkers.end(),
              [](const SortedTalkerEntry &a, const SortedTalkerEntry &b) { return a.bytes > b.bytes; });
}

void StatsPanel::rebuildSortedPorts() {
    m_sortedPorts.clear();
    for (auto it = m_dstPorts.cbegin(); it != m_dstPorts.cend(); ++it)
        m_sortedPorts.append({it.key(), it.value().packetCount, it.value().byteCount});
    std::sort(m_sortedPorts.begin(), m_sortedPorts.end(),
              [](const SortedPortEntry &a, const SortedPortEntry &b) { return a.packets > b.packets; });
}

void StatsPanel::recomputeAll() {
    m_protocols.clear();
    m_srcHosts.clear();
    m_dstHosts.clear();
    m_dstPorts.clear();
    m_timeBuckets.clear();
    m_totalBytes = 0;
    m_totalPackets = 0;
    m_tcpCount = 0;
    m_udpCount = 0;
    m_icmpCount = 0;
    m_otherCount = 0;
    m_inboundCount = 0;
    m_outboundCount = 0;
    for (int i = 0; i < kSizeBucketCount; ++i)
        m_sizeBuckets[i].count = 0;
    m_lastProcessed = 0;
    refresh();
}

void StatsPanel::recomputeTimeSeries() {
    m_timeBuckets.clear();
    m_peakPps = 0;
    m_peakBps = 0;
    int count = m_store->count();
    auto all = m_store->readRange(0, count);
    for (const auto &pkt : all) {
        if (!pkt) continue;
        qint64 tsMs = pkt->timestamp.toMSecsSinceEpoch();
        qint64 bucketMs = (tsMs / (m_bucketSeconds * 1000)) * (m_bucketSeconds * 1000);
        if (m_timeBuckets.empty() || m_timeBuckets.back().timestampMs != bucketMs) {
            m_timeBuckets.push_back({bucketMs, 1, static_cast<qint64>(pkt->length())});
        } else {
            m_timeBuckets.back().packets++;
            m_timeBuckets.back().bytes += pkt->length();
        }
        while (static_cast<int>(m_timeBuckets.size()) > kMaxTimeBuckets)
            m_timeBuckets.pop_front();
    }
    for (auto &bucket : m_timeBuckets) {
        if (bucket.packets > m_peakPps) m_peakPps = bucket.packets;
        if (bucket.bytes > m_peakBps)   m_peakBps = bucket.bytes;
    }
}

QString StatsPanel::exportCsv() const {

    QString csv;
    csv += "Section,Key,Packets,Bytes\n";

    for (auto it = m_protocols.cbegin(); it != m_protocols.cend(); ++it)
        csv += QString("Protocol,%1,%2,%3\n").arg(it.key()).arg(it.value().packetCount).arg(it.value().byteCount);

    for (auto it = m_srcHosts.cbegin(); it != m_srcHosts.cend(); ++it)
        csv += QString("SourceHost,%1,%2,%3\n").arg(it.key()).arg(it.value().packetCount).arg(it.value().byteCount);

    for (auto it = m_dstHosts.cbegin(); it != m_dstHosts.cend(); ++it)
        csv += QString("DestHost,%1,%2,%3\n").arg(it.key()).arg(it.value().packetCount).arg(it.value().byteCount);

    for (auto it = m_dstPorts.cbegin(); it != m_dstPorts.cend(); ++it)
        csv += QString("DestPort,%1,%2,%3\n").arg(it.key()).arg(it.value().packetCount).arg(it.value().byteCount);

    for (const auto &bucket : m_timeBuckets) {
        csv += QString("TimeBucket,%1,%2,%3\n")
                   .arg(QDateTime::fromMSecsSinceEpoch(bucket.timestampMs).toString(Qt::ISODate))
                   .arg(bucket.packets).arg(bucket.bytes);
    }

    return csv;
}

static QString formatBytes(qint64 bytes) {
    if (bytes < 1024)                return QString::number(bytes) + " B";
    if (bytes < 1024LL * 1024)       return QString::number(bytes / 1024.0, 'f', 1) + " KB";
    if (bytes < 1024LL * 1024 * 1024) return QString::number(bytes / (1024.0 * 1024.0), 'f', 1) + " MB";
    return QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 2) + " GB";
}

static QString formatRate(qint64 bytesPerBucket, int bucketSeconds) {
    double bps = static_cast<double>(bytesPerBucket) / qMax(1, bucketSeconds);
    if (bps < 1024)                return QString::number(bps, 'f', 0) + " B/s";
    if (bps < 1024 * 1024)        return QString::number(bps / 1024.0, 'f', 1) + " KB/s";
    return QString::number(bps / (1024.0 * 1024.0), 'f', 1) + " MB/s";
}

QColor StatsPanel::protocolColor(const QString &proto) const {
    return ::protocolColor(proto);
}

void StatsPanel::paintEvent(QPaintEvent *) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    int w = width();
    int y = kPadding;

    QRect cardsArea(kPadding, y, w - kPadding * 2, kCardHeight);
    paintSummaryCards(p, cardsArea);
    y += kCardHeight + kSectionGap;

    int halfW = (w - kPadding * 3) / 2;

    QRect protoArea(kPadding, y, halfW, kHeaderHeight + kChartHeight);
    paintSectionHeader(p, protoArea.x(), protoArea.y(), protoArea.width(), "Protocol Distribution");
    paintProtocolChart(p, QRect(protoArea.x(), protoArea.y() + kHeaderHeight, protoArea.width(), kChartHeight));

    QRect throughputArea(kPadding * 2 + halfW, y, halfW, kHeaderHeight + kChartHeight);
    paintSectionHeader(p, throughputArea.x(), throughputArea.y(), throughputArea.width(), "Throughput");
    paintThroughputChart(p, QRect(throughputArea.x(), throughputArea.y() + kHeaderHeight, throughputArea.width(), kChartHeight));

    y += kHeaderHeight + kChartHeight + kSectionGap;

    QRect talkersArea(kPadding, y, halfW, kHeaderHeight + kChartHeight);
    paintSectionHeader(p, talkersArea.x(), talkersArea.y(), talkersArea.width(), "Top Talkers");
    paintTopTalkers(p, QRect(talkersArea.x(), talkersArea.y() + kHeaderHeight, talkersArea.width(), kChartHeight));

    QRect portArea(kPadding * 2 + halfW, y, halfW, kHeaderHeight + kChartHeight);
    paintSectionHeader(p, portArea.x(), portArea.y(), portArea.width(), "Destination Ports");
    paintPortChart(p, QRect(portArea.x(), portArea.y() + kHeaderHeight, portArea.width(), kChartHeight));

    y += kHeaderHeight + kChartHeight + kSectionGap;

    QRect sizeArea(kPadding, y, w - kPadding * 2, kHeaderHeight + kChartHeight);
    paintSectionHeader(p, sizeArea.x(), sizeArea.y(), sizeArea.width(), "Packet Size Distribution");
    paintSizeDistribution(p, QRect(sizeArea.x(), sizeArea.y() + kHeaderHeight, sizeArea.width(), kChartHeight));
}

void StatsPanel::resizeEvent(QResizeEvent *event) {
    QWidget::resizeEvent(event);
    update();
}

void StatsPanel::paintSectionHeader(QPainter &p, int x, int y, int w, const QString &title) {
    p.setFont(m_headerFont);
    p.setPen(m_text);
    p.drawText(QRect(x, y, w, kHeaderHeight), Qt::AlignLeft | Qt::AlignVCenter, title);
    p.setPen(m_border);
    p.drawLine(x, y + kHeaderHeight - 2, x + w, y + kHeaderHeight - 2);
}

void StatsPanel::paintLockedOverlay(QPainter &p, const QRect &area) {
    p.save();
    p.setBrush(QColor(0, 0, 0, 80));
    p.setPen(Qt::NoPen);
    p.drawRoundedRect(area, 6, 6);

    QPixmap lock(QStringLiteral(":/icons/lock-badge.svg"));
    int lockSize = 24;
    p.drawPixmap(area.center().x() - lockSize / 2,
                 area.center().y() - lockSize / 2 - 10,
                 lockSize, lockSize, lock);

    p.setFont(m_labelFont);
    p.setPen(m_subtext);
    p.drawText(QRect(area.x(), area.center().y() + 8, area.width(), 20),
               Qt::AlignHCenter, QStringLiteral("Pro"));
    p.restore();
}

void StatsPanel::paintSummaryCards(QPainter &p, const QRect &area) {
    struct Card {
        QString label;
        QString value;
        QColor  color;
    };

    qint64 lastBucketBytes = 0;
    int lastBucketPkts = 0;
    if (!m_timeBuckets.empty()) {
        lastBucketBytes = m_timeBuckets.back().bytes;
        lastBucketPkts  = m_timeBuckets.back().packets;
    }

    Card cards[] = {
        {"Total Packets", QString::number(m_totalPackets),                     m_blue},
        {"Total Bytes",   formatBytes(m_totalBytes),                           m_green},
        {"Current Rate",  formatRate(lastBucketBytes, m_bucketSeconds),        m_yellow},
        {"Packets/s",     QString::number(lastBucketPkts / qMax(1, m_bucketSeconds)), m_peach},
        {"Peak PPS",      QString::number(m_peakPps / qMax(1, m_bucketSeconds)), m_mauve},
        {"Inbound",       QString::number(m_inboundCount),                     m_teal},
        {"Outbound",      QString::number(m_outboundCount),                    m_red},
    };

    int cardCount = 7;
    int gap = 8;
    int cardW = (area.width() - gap * (cardCount - 1)) / cardCount;

    for (int i = 0; i < cardCount; ++i) {
        QRect cardRect(area.x() + i * (cardW + gap), area.y(), cardW, area.height());

        p.setPen(Qt::NoPen);
        p.setBrush(m_cardBg);
        p.drawRoundedRect(cardRect, 6, 6);

        p.setPen(m_border);
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(cardRect, 6, 6);

        p.setPen(cards[i].color);
        p.setFont(m_valueFont);
        p.drawText(cardRect.adjusted(10, 8, -10, -22), Qt::AlignLeft | Qt::AlignBottom, cards[i].value);

        p.setPen(m_dimText);
        p.setFont(m_smallFont);
        p.drawText(cardRect.adjusted(10, 22, -10, -6), Qt::AlignLeft | Qt::AlignBottom, cards[i].label);
    }
}

void StatsPanel::paintProtocolChart(QPainter &p, const QRect &area) {
    if (m_sortedProtocols.isEmpty()) {
        p.setPen(m_dimText);
        p.setFont(m_labelFont);
        p.drawText(area, Qt::AlignCenter, "No data");
        return;
    }

    const auto &entries = m_sortedProtocols;

    int maxCount = entries.first().count;
    if (maxCount == 0) return;

    int barH = qMin(20, (area.height() - 10) / qMax(1, entries.size()));
    int labelW = 100;
    int valueW = 80;
    int barAreaW = area.width() - labelW - valueW - 20;

    int y = area.y() + 6;
    for (int i = 0; i < entries.size() && i < 12; ++i) {
        const auto &e = entries[i];

        p.setPen(m_text);
        p.setFont(m_smallFont);
        p.drawText(QRect(area.x(), y, labelW - 4, barH), Qt::AlignLeft | Qt::AlignVCenter, e.name);

        int barW = static_cast<int>(static_cast<double>(e.count) / maxCount * barAreaW);
        barW = qMax(barW, 2);

        QRect barRect(area.x() + labelW, y + 2, barW, barH - 4);
        p.setPen(Qt::NoPen);
        p.setBrush(e.color);
        p.setOpacity(0.8);
        p.drawRoundedRect(barRect, 3, 3);
        p.setOpacity(1.0);

        p.setPen(m_subtext);
        QString valText = QString("%1  %2").arg(e.count).arg(formatBytes(e.bytes));
        p.drawText(QRect(area.x() + labelW + barAreaW + 4, y, valueW, barH),
                   Qt::AlignLeft | Qt::AlignVCenter, valText);

        y += barH;
    }
}

void StatsPanel::paintThroughputChart(QPainter &p, const QRect &area) {
    if (m_timeBuckets.size() < 2) {
        p.setPen(m_dimText);
        p.setFont(m_labelFont);
        p.drawText(area, Qt::AlignCenter, "Collecting data...");
        return;
    }

    int leftMargin = 60;
    int bottomMargin = 24;
    QRect chartRect(area.x() + leftMargin, area.y() + 8,
                    area.width() - leftMargin - 8, area.height() - bottomMargin - 8);

    p.setPen(QPen(m_gridLine, 1, Qt::DotLine));
    for (int i = 0; i <= 4; ++i) {
        int gy = chartRect.y() + chartRect.height() * i / 4;
        p.drawLine(chartRect.x(), gy, chartRect.right(), gy);
    }

    qint64 maxBytes = 1;
    for (const auto &b : m_timeBuckets)
        if (b.bytes > maxBytes) maxBytes = b.bytes;

    p.setFont(m_smallFont);
    p.setPen(m_dimText);
    for (int i = 0; i <= 4; ++i) {
        int gy = chartRect.y() + chartRect.height() * i / 4;
        qint64 val = maxBytes * (4 - i) / 4;
        p.drawText(QRect(area.x(), gy - 8, leftMargin - 6, 16),
                   Qt::AlignRight | Qt::AlignVCenter, formatRate(val, m_bucketSeconds));
    }

    int n = static_cast<int>(m_timeBuckets.size());
    double xStep = static_cast<double>(chartRect.width()) / qMax(1, n - 1);

    QPainterPath fillPath;
    QPainterPath linePath;

    for (int i = 0; i < n; ++i) {
        double x = chartRect.x() + i * xStep;
        double y = chartRect.bottom() - (static_cast<double>(m_timeBuckets[i].bytes) / maxBytes) * chartRect.height();

        if (i == 0) {
            linePath.moveTo(x, y);
            fillPath.moveTo(x, chartRect.bottom());
            fillPath.lineTo(x, y);
        } else {
            linePath.lineTo(x, y);
            fillPath.lineTo(x, y);
        }
    }

    fillPath.lineTo(chartRect.x() + (n - 1) * xStep, chartRect.bottom());
    fillPath.closeSubpath();

    p.setPen(Qt::NoPen);
    p.setBrush(m_chartFill);
    p.drawPath(fillPath);

    p.setPen(QPen(m_blue, 2));
    p.setBrush(Qt::NoBrush);
    p.drawPath(linePath);

    if (n > 1) {
        p.setPen(m_dimText);
        p.setFont(m_smallFont);
        auto oldest = QDateTime::fromMSecsSinceEpoch(m_timeBuckets.front().timestampMs);
        auto newest = QDateTime::fromMSecsSinceEpoch(m_timeBuckets.back().timestampMs);
        p.drawText(QRect(chartRect.x(), chartRect.bottom() + 4, 80, 16),
                   Qt::AlignLeft, oldest.toString("HH:mm:ss"));
        p.drawText(QRect(chartRect.right() - 80, chartRect.bottom() + 4, 80, 16),
                   Qt::AlignRight, newest.toString("HH:mm:ss"));
    }
}

void StatsPanel::paintTopTalkers(QPainter &p, const QRect &area) {
    const auto &combined = m_sortedTalkers;

    if (combined.isEmpty()) {
        p.setPen(m_dimText);
        p.setFont(m_labelFont);
        p.drawText(area, Qt::AlignCenter, "No data");
        return;
    }

    int maxPkts = 0;
    for (int i = 0; i < combined.size() && i < kMaxTopTalkers; ++i)
        maxPkts = qMax(maxPkts, combined[i].packets);
    if (maxPkts == 0) maxPkts = 1;

    int rowH = qMin(20, (area.height() - 10) / qMax(1, qMin(combined.size(), kMaxTopTalkers)));
    int ipW = 140;
    int barAreaW = area.width() - ipW - 100;
    int y = area.y() + 6;

    for (int i = 0; i < combined.size() && i < kMaxTopTalkers; ++i) {
        const auto &e = combined[i];

        p.setPen(m_text);
        p.setFont(m_smallFont);
        p.drawText(QRect(area.x(), y, ipW - 4, rowH), Qt::AlignLeft | Qt::AlignVCenter, e.ip);

        int barW = qMax(2, static_cast<int>(static_cast<double>(e.packets) / maxPkts * barAreaW));
        QRect barRect(area.x() + ipW, y + 2, barW, rowH - 4);
        p.setPen(Qt::NoPen);
        QColor barColor = (i % 2 == 0) ? m_teal : m_sky;
        p.setBrush(barColor);
        p.setOpacity(0.7);
        p.drawRoundedRect(barRect, 3, 3);
        p.setOpacity(1.0);

        p.setPen(m_subtext);
        p.drawText(QRect(area.x() + ipW + barAreaW + 4, y, 96, rowH),
                   Qt::AlignLeft | Qt::AlignVCenter, formatBytes(e.bytes));

        y += rowH;
    }
}

void StatsPanel::paintPortChart(QPainter &p, const QRect &area) {
    const auto &entries = m_sortedPorts;

    if (entries.isEmpty()) {
        p.setPen(m_dimText);
        p.setFont(m_labelFont);
        p.drawText(area, Qt::AlignCenter, "No data");
        return;
    }

    int maxPkts = entries.first().packets;
    if (maxPkts == 0) maxPkts = 1;

    int rowH = qMin(20, (area.height() - 10) / qMax(1, qMin(entries.size(), kMaxPorts)));
    int portW = 80;
    int barAreaW = area.width() - portW - 100;
    int y = area.y() + 6;

    const QColor portColors[] = {m_blue, m_green, m_peach, m_mauve, m_yellow, m_teal, m_pink, m_sky, m_flamingo, m_lavender};

    for (int i = 0; i < entries.size() && i < kMaxPorts; ++i) {
        const auto &e = entries[i];

        p.setPen(m_text);
        p.setFont(m_smallFont);
        p.drawText(QRect(area.x(), y, portW - 4, rowH),
                   Qt::AlignLeft | Qt::AlignVCenter, QString::number(e.port));

        int barW = qMax(2, static_cast<int>(static_cast<double>(e.packets) / maxPkts * barAreaW));
        QRect barRect(area.x() + portW, y + 2, barW, rowH - 4);
        p.setPen(Qt::NoPen);
        p.setBrush(portColors[i % 10]);
        p.setOpacity(0.7);
        p.drawRoundedRect(barRect, 3, 3);
        p.setOpacity(1.0);

        p.setPen(m_subtext);
        QString valText = QString("%1  %2").arg(e.packets).arg(formatBytes(e.bytes));
        p.drawText(QRect(area.x() + portW + barAreaW + 4, y, 96, rowH),
                   Qt::AlignLeft | Qt::AlignVCenter, valText);

        y += rowH;
    }
}

void StatsPanel::paintSizeDistribution(QPainter &p, const QRect &area) {
    int maxCount = 0;
    for (int i = 0; i < kSizeBucketCount; ++i)
        if (m_sizeBuckets[i].count > maxCount) maxCount = m_sizeBuckets[i].count;

    if (maxCount == 0) {
        p.setPen(m_dimText);
        p.setFont(m_labelFont);
        p.drawText(area, Qt::AlignCenter, "No data");
        return;
    }

    int gap = 6;
    int barW = (area.width() - gap * (kSizeBucketCount + 1)) / kSizeBucketCount;
    int chartBottom = area.bottom() - 24;
    int chartTop = area.y() + 8;
    int chartH = chartBottom - chartTop;

    static const QString labels[] = {
        "0-64", "65-128", "129-256", "257-512", "513-1024", "1025-1500", "1501+"
    };
    const QColor barColors[] = {m_blue, m_green, m_yellow, m_peach, m_mauve, m_teal, m_pink};

    for (int i = 0; i < kSizeBucketCount; ++i) {
        int x = area.x() + gap + i * (barW + gap);
        int barH = static_cast<int>(static_cast<double>(m_sizeBuckets[i].count) / maxCount * chartH);
        barH = qMax(barH, 0);

        QRect barRect(x, chartBottom - barH, barW, barH);
        p.setPen(Qt::NoPen);
        p.setBrush(barColors[i]);
        p.setOpacity(0.8);
        p.drawRoundedRect(barRect, 4, 4);
        p.setOpacity(1.0);

        if (m_sizeBuckets[i].count > 0) {
            p.setPen(m_text);
            p.setFont(m_smallFont);
            p.drawText(QRect(x, chartBottom - barH - 16, barW, 16),
                       Qt::AlignCenter, QString::number(m_sizeBuckets[i].count));
        }

        p.setPen(m_dimText);
        p.setFont(m_smallFont);
        p.drawText(QRect(x, chartBottom + 4, barW, 16), Qt::AlignCenter, labels[i]);
    }
}
