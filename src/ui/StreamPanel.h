#pragma once

#include <QWidget>
#include <QTabWidget>
#include <QTextEdit>
#include <QLineEdit>
#include <QLabel>
#include <QHash>
#include <QShortcut>
#include "stream/ConversationTracker.h"
#include "utils/Limits.h"

class StreamPanel : public QWidget {
    Q_OBJECT
public:
    explicit StreamPanel(const ConversationTracker *tracker, QWidget *parent = nullptr);

    bool openStream(ConversationId id, int focusStoreIndex = -1, const QString &packetProtocol = {});
    void clear();

    void saveStreamTo(const QString &path);
    QString currentStreamName() const;

signals:
    void filterRequested(const QString &filterExpr);

public slots:
    void onSaveStream();
    void onFilterStream();
    void showSearchBar();
    void hideSearchBar();
    void findNext();

private slots:
    void onStreamTabCloseRequested(int tabIndex);
    void onStreamTabChanged(int tabIndex);

private:
    struct StreamTab {
        ConversationId convId;
        QTabWidget *viewTabs;
        QTextEdit  *asciiView;
        QTextEdit  *hexView;
        QTextEdit  *rawView;
        int lastViewTab = 0;
    };

    void buildTcpViews(StreamTab &tab, const TcpStream &stream, int focusStoreIndex);
    void buildAsciiView(QTextEdit *view, const TcpStream &stream, int focusStoreIndex);
    void buildHexView(QTextEdit *view, const TcpStream &stream, int focusStoreIndex);
    void buildRawView(QTextEdit *view, const TcpStream &stream);

    void buildUdpViews(StreamTab &tab, const UdpStream &stream, int focusStoreIndex);
    void buildIcmpViews(StreamTab &tab, const IcmpConversation &conv, int focusStoreIndex);
    void buildIpViews(StreamTab &tab, const IpConversation &conv, int focusStoreIndex);

    QString formatHex(const QByteArray &data, const QColor &color) const;
    static QString humanSize(qint64 bytes);
    static QString convLabel(ConversationId id);

    const ConversationTracker *m_tracker;

    QLabel       *m_placeholder  = nullptr;
    QTabWidget   *m_streamTabs   = nullptr;

    QWidget      *m_searchBar    = nullptr;
    QLineEdit    *m_searchEdit   = nullptr;

    QHash<int, ConversationId> m_tabToConv;

    struct StreamColors {
        QString client, server, sideA, sideB, bg, text, focus, muted;
        QString overlay, mantle, surface0, surface1;
    };
    static StreamColors colors();

    static constexpr int kMaxHtmlSize = Limits::Stream::kMaxStreamHtmlSize;
};
