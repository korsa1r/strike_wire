#pragma once

#include <QAbstractScrollArea>
#include <QElapsedTimer>
#include <QHash>
#include <QSet>
#include <QTimer>
#include <QVector>
#include <QFont>
#include <memory>
#include <functional>

#include <QColor>
#include <QPen>
#include "model/Packet.h"
#include "model/PacketStore.h"

class PacketTimelineWidget : public QAbstractScrollArea {
    Q_OBJECT
public:
    explicit PacketTimelineWidget(PacketStore *store, QWidget *parent = nullptr);

    void refresh();
    std::shared_ptr<Packet> selectedPacket() const;
    void clear();

    bool isInterceptedSelected() const;

    int selectedStoreIndex() const;
    QVector<int> selectedStoreIndices() const;

    void scrollToFirst();
    void scrollToLast();

    void setAutoScroll(bool on);
    bool autoScroll() const { return m_autoScroll; }

    void scrollToStoreIndex(int storeIndex);
    void setSearchHighlight(const QVector<int> &storeIndices);
    void clearSearchHighlight();

    void invalidateDisplayCache(int storeIndex);
    void invalidateAllDisplayCache();

signals:
    void packetSelected(std::shared_ptr<Packet> pkt);
    void followStreamRequested(int storeIndex);
    void autoScrollChanged(bool on);

    void replayRequested(int storeIndex);
    void editReplayRequested(int storeIndex);
    void replayNTimesRequested(int storeIndex, int count);

    void batchEditRequested(QVector<int> storeIndices);
    void batchReplayRequested(QVector<int> storeIndices);

    void editPacketRequested(std::shared_ptr<Packet> pkt);

    void multiSelectionChanged(int count);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    bool event(QEvent *event) override;

private:
    struct ProcessGroup {
        QString processName;
        uint32_t pid = 0;
        QString label;
        QString key;
        QVector<int> packetIndices;
        bool expanded = false;
    };

    struct ProtocolGroup {
        QString protocol;
        QColor color;
        QVector<ProcessGroup> processes;
        QHash<QString, int> processLookup;
        bool expanded = true;
        int totalPackets = 0;
    };

    enum class RowType { ProtocolHeader, ProcessHeader, Packet };

    struct VirtualRow {
        RowType type;
        int groupIdx = -1;
        int processIdx = -1;
        int storeIdx = -1;
    };

    void rebuildFullIndex();
    void rebuildVirtualRows();
    void appendNewVirtualRows();
    void updateScrollBar();
    int rowAtPos(const QPoint &pos) const;
    QColor protocolColor(const QString &protocol) const;
    QString protocolAbbrev(const QString &protocol) const;
    QString processGroupKey(const Packet &pkt) const;

    void addPacketToGroups(int storeIndex, const Packet &pkt);
    void expandToStoreIndex(int storeIndex);

    struct DisplayCache {
        QString timestamp;
        QString label;
        QString process;
        QString barText;
        QColor  barColor;
        bool    outbound = false;
        bool    decrypted = false;
        bool    intercepted = false;
    };
    const DisplayCache &getDisplayCache(int storeIndex, const Packet &pkt);
    QHash<int, DisplayCache> m_displayCache;

    PacketStore   *m_store;
    int            m_lastKnownStoreCount = 0;
    int            m_lastKnownDropped = 0;
    int            m_maxPacketSize = 1;

    QVector<ProtocolGroup> m_groups;
    QHash<QString, int>    m_protoLookup;
    QVector<VirtualRow>    m_rows;
    bool                   m_rowsDirty = true;

    QSet<int>              m_protoHeadersAdded;
    QSet<quint64>          m_processHeadersAdded;
    QHash<quint64, int>    m_processPacketRowCounts;

    int  m_selectedRow = -1;
    int  m_selectedStoreIdx = -1;
    int  m_hoverRow = -1;

    QSet<int> m_selectedStoreIndices;

    bool m_autoScroll = false;
    QRect m_followBtnRect;

    QSet<int> m_searchHighlight;

    int            m_animStartRow = -1;
    bool           m_animRunning = false;
    QElapsedTimer  m_animTimer;
    QTimer        *m_animTick = nullptr;
    static constexpr int kAnimDurationMs = 150;

    QFont m_tsFont;
    QFont m_labelFont;
    QFont m_barFont;
    QFont m_headerFont;
    QFont m_processFont;
    bool m_fontsCached = false;

    void refreshThemeColors();

    QColor m_bgBase, m_bgDark, m_borderColor;
    QColor m_textColor, m_timestampColor, m_processColor, m_processTextColor;
    QColor m_arrowColor, m_barTextColor;
    QColor m_selectionBg, m_selBorderColor;
    QColor m_multiSelBg, m_multiSelBar;
    QColor m_hoverBg;
    QColor m_searchBg, m_searchBar;
    QColor m_outboundArrow, m_inboundArrow;
    QColor m_shieldColor, m_lockColor;
    QPen m_borderPen, m_borderAlphaPen, m_borderAlpha2Pen;

    static constexpr int kRowHeight = 24;
    static constexpr int kTimestampWidth = 88;
    static constexpr int kLabelWidth = 260;
    static constexpr int kProcessWidth = 130;
    static constexpr int kBarLeftPad = 8;
    static constexpr int kBarRightPad = 16;
    static constexpr int kBarHeight = 14;
    static constexpr int kMinBarWidth = 6;
    static constexpr int kIndent = 20;
    static constexpr int kArrowSize = 10;
};
