#pragma once

#include <QWidget>
#include <QTimer>
#include <QHash>
#include <QVector>
#include <QColor>
#include <QElapsedTimer>
#include <deque>
#include <cstdint>

class PacketStore;

struct ProtocolStat {
    int    packetCount = 0;
    qint64 byteCount   = 0;
};

struct HostStat {
    int    packetCount = 0;
    qint64 byteCount   = 0;
};

struct PortStat {
    int    packetCount = 0;
    qint64 byteCount   = 0;
};

struct TimeBucket {
    qint64 timestampMs = 0;
    int    packets     = 0;
    qint64 bytes       = 0;
};

struct SizeBucket {
    int rangeStart = 0;
    int rangeEnd   = 0;
    int count      = 0;
};

struct SortedProtocolEntry {
    QString name;
    int count = 0;
    qint64 bytes = 0;
    QColor color;
};

struct SortedTalkerEntry {
    QString ip;
    int packets = 0;
    qint64 bytes = 0;
};

struct SortedPortEntry {
    uint16_t port = 0;
    int packets = 0;
    qint64 bytes = 0;
};

class StatsPanel : public QWidget {
    Q_OBJECT
public:
    explicit StatsPanel(PacketStore *store, QWidget *parent = nullptr);

    void reset();
    void setTimeBucketSeconds(int seconds);
    QString exportCsv() const;

protected:
    void paintEvent(QPaintEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;

public slots:
    void refresh();

private:
    void recomputeAll();
    void recomputeTimeSeries();
    void paintProtocolChart(QPainter &p, const QRect &area);
    void paintThroughputChart(QPainter &p, const QRect &area);
    void paintTopTalkers(QPainter &p, const QRect &area);
    void paintPortChart(QPainter &p, const QRect &area);
    void paintSizeDistribution(QPainter &p, const QRect &area);
    void paintSummaryCards(QPainter &p, const QRect &area);
    void paintSectionHeader(QPainter &p, int x, int y, int w, const QString &title);
    void paintLockedOverlay(QPainter &p, const QRect &area);
    QColor protocolColor(const QString &proto) const;
    void rebuildSortedProtocols();
    void rebuildSortedTalkers();
    void rebuildSortedPorts();
    void refreshColors();

    PacketStore *m_store;
    int          m_lastProcessed = 0;
    QTimer      *m_refreshTimer  = nullptr;

    QHash<QString, ProtocolStat> m_protocols;
    QHash<QString, HostStat>     m_srcHosts;
    QHash<QString, HostStat>     m_dstHosts;
    QHash<uint16_t, PortStat>    m_dstPorts;

    std::deque<TimeBucket> m_timeBuckets;
    int m_bucketSeconds = 1;

    static constexpr int kSizeBucketCount = 7;
    SizeBucket m_sizeBuckets[kSizeBucketCount];

    qint64 m_totalBytes     = 0;
    int    m_totalPackets   = 0;
    int    m_tcpCount       = 0;
    int    m_udpCount       = 0;
    int    m_icmpCount      = 0;
    int    m_otherCount     = 0;
    int    m_inboundCount   = 0;
    int    m_outboundCount  = 0;

    int    m_peakPps        = 0;
    qint64 m_peakBps        = 0;

    QFont m_headerFont{"Segoe UI", 11};
    QFont m_labelFont{"Segoe UI", 9};
    QFont m_valueFont{"Consolas", 10};
    QFont m_smallFont{"Consolas", 8};

    static constexpr int kCardHeight    = 64;
    static constexpr int kSectionGap    = 16;
    static constexpr int kHeaderHeight  = 28;
    static constexpr int kChartHeight   = 180;
    static constexpr int kPadding       = 16;
    static constexpr int kMaxTimeBuckets = 120;
    static constexpr int kMaxTopTalkers  = 10;
    static constexpr int kMaxPorts       = 10;

    QVector<SortedProtocolEntry> m_sortedProtocols;
    QVector<SortedTalkerEntry> m_sortedTalkers;
    QVector<SortedPortEntry> m_sortedPorts;

    QColor m_bg, m_cardBg, m_border, m_text, m_subtext, m_dimText;
    QColor m_green, m_red, m_yellow, m_blue, m_mauve, m_peach;
    QColor m_teal, m_pink, m_flamingo, m_sky, m_lavender;
    QColor m_gridLine, m_chartFill;
};
