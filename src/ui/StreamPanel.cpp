#include "StreamPanel.h"
#include "utils/PacketNameUtils.h"
#include "log/Logger.h"
#include "settings/AppSettings.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QFileDialog>
#include <QMessageBox>
#include <QScrollBar>
#include <QInputDialog>

StreamPanel::StreamColors StreamPanel::colors() {
    auto tc = AppSettings::currentColors();
    return {
        tc.accent, tc.red, tc.accent, tc.red,
        tc.base, tc.text, tc.surface0, tc.surface2,
        tc.overlay, tc.mantle, tc.surface0, tc.surface1
    };
}

StreamPanel::StreamPanel(const ConversationTracker *tracker, QWidget *parent)
    : QWidget(parent), m_tracker(tracker)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    m_placeholder = new QLabel("Select a packet and click Follow Stream in the toolbar");
    m_placeholder->setAlignment(Qt::AlignCenter);
    m_placeholder->setStyleSheet(QString("color: %1; font-size: 12pt; padding: 40px;")
        .arg(AppSettings::currentColors().overlay));

    m_streamTabs = new QTabWidget;
    m_streamTabs->setTabsClosable(true);
    m_streamTabs->setMovable(true);
    m_streamTabs->setDocumentMode(true);
    m_streamTabs->setStyleSheet(
        "QTabBar::tab { min-width: 60px; max-width: 300px; padding: 6px 12px; }");
    m_streamTabs->hide();

    m_searchBar = new QWidget(this);
    auto *searchLayout = new QHBoxLayout(m_searchBar);
    searchLayout->setContentsMargins(4, 2, 4, 2);
    searchLayout->setSpacing(4);
    m_searchEdit = new QLineEdit;
    m_searchEdit->setPlaceholderText("Find in stream...");
    auto stc = colors();
    m_searchEdit->setStyleSheet(QString("QLineEdit { background: %1; color: %2; "
                                "border: 1px solid %3; padding: 3px 6px; }")
                                .arg(stc.mantle, stc.text, stc.surface0));
    auto *findBtn = new QPushButton("Find Next");
    findBtn->setStyleSheet(QString("QPushButton { background: %1; color: %2; "
                           "border: none; padding: 4px 10px; }"
                           "QPushButton:hover { background: %3; }")
                           .arg(stc.surface0, stc.text, stc.surface1));
    auto *closeSearchBtn = new QPushButton("\u00d7");
    closeSearchBtn->setFixedWidth(24);
    closeSearchBtn->setStyleSheet(findBtn->styleSheet());
    searchLayout->addWidget(new QLabel("Find:"));
    searchLayout->addWidget(m_searchEdit, 1);
    searchLayout->addWidget(findBtn);
    searchLayout->addWidget(closeSearchBtn);
    m_searchBar->hide();

    connect(findBtn, &QPushButton::clicked, this, &StreamPanel::findNext);
    connect(closeSearchBtn, &QPushButton::clicked, this, &StreamPanel::hideSearchBar);
    connect(m_searchEdit, &QLineEdit::returnPressed, this, &StreamPanel::findNext);

    auto *findShortcut = new QShortcut(QKeySequence::Find, this);
    connect(findShortcut, &QShortcut::activated, this, &StreamPanel::showSearchBar);

    layout->addWidget(m_placeholder, 1);
    layout->addWidget(m_streamTabs, 1);
    layout->addWidget(m_searchBar);

    connect(m_streamTabs, &QTabWidget::tabCloseRequested,
            this, &StreamPanel::onStreamTabCloseRequested);
    connect(m_streamTabs, &QTabWidget::currentChanged,
            this, &StreamPanel::onStreamTabChanged);
}

QString StreamPanel::humanSize(qint64 bytes) {
    if (bytes < 1024)
        return QString("%1 B").arg(bytes);
    if (bytes < 1024 * 1024)
        return QString("%1 KB").arg(bytes / 1024.0, 0, 'f', 1);
    return QString("%1 MB").arg(bytes / (1024.0 * 1024.0), 0, 'f', 2);
}

void StreamPanel::showSearchBar() {
    m_searchBar->show();
    m_searchEdit->setFocus();
    m_searchEdit->selectAll();
}

void StreamPanel::hideSearchBar() {
    m_searchBar->hide();
}

void StreamPanel::findNext() {
    QString text = m_searchEdit->text();
    if (text.isEmpty()) return;

    int tabIdx = m_streamTabs->currentIndex();
    if (tabIdx <= 0) return;

    QWidget *container = m_streamTabs->widget(tabIdx);
    if (!container) return;

    auto *viewTabs = container->findChild<QTabWidget*>();
    if (!viewTabs) return;

    auto *textEdit = qobject_cast<QTextEdit*>(viewTabs->currentWidget());
    if (!textEdit) return;

    if (!textEdit->find(text)) {
        textEdit->moveCursor(QTextCursor::Start);
        textEdit->find(text);
    }
}

QString StreamPanel::convLabel(ConversationId id) {
    switch (id.protocol) {
    case ConvProto::Tcp:  return QString("TCP Stream %1").arg(id.index + 1);
    case ConvProto::Udp:  return QString("UDP Stream %1").arg(id.index + 1);
    case ConvProto::Icmp: return QString("ICMP Conv %1").arg(id.index + 1);
    case ConvProto::Ip:   return QString("IP Conv %1").arg(id.index + 1);
    }
    return QString("Stream %1").arg(id.index + 1);
}

bool StreamPanel::openStream(ConversationId id, int focusStoreIndex, const QString &packetProtocol) {
    if (id.index < 0) return false;

    for (int i = 0; i < m_streamTabs->count(); ++i) {
        auto it = m_tabToConv.find(i);
        if (it != m_tabToConv.end() && it.value() == id) {
            m_streamTabs->setCurrentIndex(i);
            return true;
        }
    }

    QString label = convLabel(id);
    QString defaultName;
    QString infoText;

    defaultName = packetProtocol.isEmpty()
        ? label
        : QString("%1 - %2").arg(label, packetProtocol);

    auto sc = colors();

    if (id.protocol == ConvProto::Tcp) {
        auto *s = m_tracker->tcp().streamAt(id.index);
        if (!s) return false;
        uint32_t clientBytes = s->client.totalBytes();
        uint32_t serverBytes = s->server.totalBytes();
        QString dur;
        if (!s->orderedSegments.empty()) {
            qint64 ms = s->orderedSegments.front().timestamp.msecsTo(s->orderedSegments.back().timestamp);
            if (ms < 1000) dur = QString("%1 ms").arg(ms);
            else if (ms < 60000) dur = QString("%1 s").arg(ms / 1000.0, 0, 'f', 2);
            else dur = QString("%1 min %2 s").arg(ms / 60000).arg((ms % 60000) / 1000.0, 0, 'f', 1);
        }
        infoText = QString("%1  |  <span style='color:%2'>%3:%4</span> &#x2194; "
                           "<span style='color:%5'>%6:%7</span>  |  %8 packets  |  "
                           "<span style='color:%2'>%9</span> / <span style='color:%5'>%10</span>")
            .arg(label).arg(sc.client).arg(s->clientIp).arg(s->clientPort)
            .arg(sc.server).arg(s->serverIp).arg(s->serverPort)
            .arg(s->packetIndices.size()).arg(humanSize(clientBytes)).arg(humanSize(serverBytes));
        if (!dur.isEmpty()) infoText += QString("  |  %1").arg(dur);
    } else if (id.protocol == ConvProto::Udp) {
        auto *s = m_tracker->udp().streamAt(id.index);
        if (!s) return false;
        qint64 totalBytes = 0;
        for (const auto &dg : s->datagrams) totalBytes += dg.payload.size();
        infoText = QString("%1  |  <span style='color:%2'>%3:%4</span> &#x2194; "
                           "<span style='color:%5'>%6:%7</span>  |  %8 datagrams  |  %9")
            .arg(label).arg(sc.sideA).arg(s->clientIp).arg(s->clientPort)
            .arg(sc.sideB).arg(s->serverIp).arg(s->serverPort)
            .arg(s->datagrams.size()).arg(humanSize(totalBytes));
    } else if (id.protocol == ConvProto::Icmp) {
        auto *c = m_tracker->icmp().conversationAt(id.index);
        if (!c) return false;
        infoText = QString("%1  |  <span style='color:%2'>%3</span> &#x2194; "
                           "<span style='color:%4'>%5</span>  |  %6 messages")
            .arg(label).arg(sc.sideA).arg(c->ipA).arg(sc.sideB).arg(c->ipB)
            .arg(c->entries.size());
    } else {
        auto *c = m_tracker->ip().conversationAt(id.index);
        if (!c) return false;
        infoText = QString("%1  |  <span style='color:%2'>%3</span> &#x2194; "
                           "<span style='color:%4'>%5</span>  |  %6 packets")
            .arg(label).arg(sc.sideA).arg(c->ipA).arg(sc.sideB).arg(c->ipB)
            .arg(c->entries.size());
    }

    bool nameOk = false;
    QString streamName = QInputDialog::getText(this, "Name This Stream",
        "Enter a name for the stream tab:", QLineEdit::Normal,
        defaultName, &nameOk);
    if (!nameOk || streamName.trimmed().isEmpty()) return false;

    auto *container = new QWidget;
    auto *containerLayout = new QVBoxLayout(container);
    containerLayout->setContentsMargins(0, 0, 0, 0);
    containerLayout->setSpacing(0);

    auto *infoLabel = new QLabel;
    infoLabel->setWordWrap(true);
    infoLabel->setStyleSheet(QString("font-size: 10pt; padding: 6px 8px; background: %1; "
                             "border-bottom: 1px solid %2;").arg(sc.mantle, sc.surface0));
    infoLabel->setText(infoText);
    containerLayout->addWidget(infoLabel);

    auto *viewTabs = new QTabWidget;
    viewTabs->setStyleSheet(QString(
        "QTabWidget::pane { border: none; border-top: 1px solid %1; }"
        "QTabBar::tab { padding: 4px 12px; }").arg(sc.surface0));

    auto *asciiView = new QTextEdit;
    asciiView->setReadOnly(true);
    asciiView->setStyleSheet(QString(
        "QTextEdit { background: %1; color: %2; border: none; "
        "font-family: Consolas; font-size: 10pt; }").arg(sc.bg, sc.text));

    auto *hexView = new QTextEdit;
    hexView->setReadOnly(true);
    hexView->setStyleSheet(asciiView->styleSheet());

    auto *rawView = new QTextEdit;
    rawView->setReadOnly(true);
    rawView->setStyleSheet(asciiView->styleSheet());

    viewTabs->addTab(asciiView, "ASCII");
    viewTabs->addTab(hexView, "Hex");
    viewTabs->addTab(rawView, "Raw");

    containerLayout->addWidget(viewTabs, 1);

    StreamTab tab;
    tab.convId = id;
    tab.viewTabs = viewTabs;
    tab.asciiView = asciiView;
    tab.hexView = hexView;
    tab.rawView = rawView;

    if (id.protocol == ConvProto::Tcp) {
        auto *s = m_tracker->tcp().streamAt(id.index);
        if (s) buildTcpViews(tab, *s, focusStoreIndex);
    } else if (id.protocol == ConvProto::Udp) {
        auto *s = m_tracker->udp().streamAt(id.index);
        if (s) buildUdpViews(tab, *s, focusStoreIndex);
    } else if (id.protocol == ConvProto::Icmp) {
        auto *c = m_tracker->icmp().conversationAt(id.index);
        if (c) buildIcmpViews(tab, *c, focusStoreIndex);
    } else {
        auto *c = m_tracker->ip().conversationAt(id.index);
        if (c) buildIpViews(tab, *c, focusStoreIndex);
    }

    ConversationId capturedId = id;
    int fsi = focusStoreIndex;
    connect(viewTabs, &QTabWidget::currentChanged, this,
        [this, asciiView, hexView, rawView, capturedId, fsi](int idx) {
        if (capturedId.protocol == ConvProto::Tcp) {
            auto *s = m_tracker->tcp().streamAt(capturedId.index);
            if (!s) return;
            if (idx == 0 && asciiView->document()->isEmpty())
                buildAsciiView(asciiView, *s, fsi);
            else if (idx == 1 && hexView->document()->isEmpty())
                buildHexView(hexView, *s, fsi);
            else if (idx == 2 && rawView->document()->isEmpty())
                buildRawView(rawView, *s);
        }
    });

    QString tabTitle = PacketNameUtils::displayName(streamName);
    int tabIdx = m_streamTabs->addTab(container, tabTitle);
    m_streamTabs->setCurrentIndex(tabIdx);
    m_tabToConv[tabIdx] = id;

    m_placeholder->hide();
    m_streamTabs->show();
    return true;
}

void StreamPanel::clear() {
    while (m_streamTabs->count() > 0) {
        QWidget *w = m_streamTabs->widget(0);
        m_streamTabs->removeTab(0);
        delete w;
    }
    m_tabToConv.clear();
    m_streamTabs->hide();
    m_placeholder->show();
}

void StreamPanel::onStreamTabCloseRequested(int tabIndex) {
    QWidget *w = m_streamTabs->widget(tabIndex);
    m_tabToConv.remove(tabIndex);

    QHash<int, ConversationId> updated;
    for (auto it = m_tabToConv.begin(); it != m_tabToConv.end(); ++it) {
        int key = it.key();
        if (key > tabIndex) key--;
        updated[key] = it.value();
    }
    m_tabToConv = updated;

    m_streamTabs->removeTab(tabIndex);
    delete w;

    if (m_streamTabs->count() == 0) {
        m_streamTabs->hide();
        m_placeholder->show();
    }
}

void StreamPanel::onStreamTabChanged(int) {
}

void StreamPanel::buildTcpViews(StreamTab &tab, const TcpStream &stream, int focusStoreIndex) {
    buildAsciiView(tab.asciiView, stream, focusStoreIndex);
}

void StreamPanel::buildAsciiView(QTextEdit *view, const TcpStream &stream, int focusStoreIndex) {
    view->clear();
    auto sc = colors();

    QString html;
    html += "<pre style='white-space: pre-wrap; word-wrap: break-word;'>";

    qint64 totalPayload = 0;
    for (const auto &seg : stream.orderedSegments)
        totalPayload += seg.payload.size();

    bool truncated = false;
    for (const auto &seg : stream.orderedSegments) {
        if (html.size() > kMaxHtmlSize) {
            truncated = true;
            break;
        }

        const QString &color = seg.fromClient ? sc.client : sc.server;
        bool isFocused = (focusStoreIndex >= 0 && seg.storeIndex == focusStoreIndex);

        html += QString("<a name='pkt_%1'></a>").arg(seg.storeIndex);

        QString text;
        text.reserve(seg.payload.size());
        for (char c : seg.payload) {
            if (c == '<') text += "&lt;";
            else if (c == '>') text += "&gt;";
            else if (c == '&') text += "&amp;";
            else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                text += QChar(c);
            else
                text += QChar(0xB7);
        }

        if (isFocused) {
            html += QString("<span style='color:%1; background:%2'>%3</span>")
                        .arg(color, sc.focus, text);
        } else {
            html += QString("<span style='color:%1'>%2</span>").arg(color, text);
        }
    }

    if (truncated) {
        html += QString("<br/><span style='color:%1'>[Stream truncated — %2 total]</span>")
                    .arg(sc.muted).arg(humanSize(totalPayload));
    }

    html += "</pre>";
    view->setHtml(html);

    if (focusStoreIndex >= 0) {
        view->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
    }
}

void StreamPanel::buildHexView(QTextEdit *view, const TcpStream &stream, int focusStoreIndex) {
    view->clear();
    auto sc = colors();

    QString html = "<pre style='font-family: Consolas; font-size: 9pt;'>";

    qint64 totalPayload = 0;
    for (const auto &seg : stream.orderedSegments)
        totalPayload += seg.payload.size();

    bool truncated = false;
    for (const auto &seg : stream.orderedSegments) {
        if (html.size() > kMaxHtmlSize) {
            truncated = true;
            break;
        }

        bool isFocused = (focusStoreIndex >= 0 && seg.storeIndex == focusStoreIndex);
        QColor color(seg.fromClient ? sc.client : sc.server);
        QString dir = seg.fromClient ? "CLIENT" : "SERVER";

        html += QString("<a name='pkt_%1'></a>").arg(seg.storeIndex);

        if (isFocused) {
            html += QString("<span style='color:%1; background:%2'>--- %3 (%4) ---</span>\n")
                        .arg(sc.muted, sc.focus).arg(dir).arg(humanSize(seg.payload.size()));
        } else {
            html += QString("<span style='color:%1'>--- %2 (%3) ---</span>\n")
                        .arg(sc.muted).arg(dir).arg(humanSize(seg.payload.size()));
        }

        if (isFocused)
            html += QString("<span style='background:%1'>").arg(sc.focus);
        html += formatHex(seg.payload, color);
        if (isFocused)
            html += "</span>";
        html += "\n";
    }

    if (truncated) {
        html += QString("<span style='color:%1'>[Stream truncated — %2 total]</span>\n")
                    .arg(sc.muted).arg(humanSize(totalPayload));
    }

    html += "</pre>";
    view->setHtml(html);

    if (focusStoreIndex >= 0) {
        view->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
    }
}

void StreamPanel::buildRawView(QTextEdit *view, const TcpStream &stream) {
    view->clear();

    QByteArray clientData = stream.clientData();
    QByteArray serverData = stream.serverData();
    qint64 totalPayload = clientData.size() + serverData.size();

    QString html = "<pre style='font-family: Consolas; font-size: 9pt;'>";

    auto sc = colors();

    if (!clientData.isEmpty()) {
        html += QString("<span style='color:%1'>===== CLIENT DATA (%2) =====</span>\n")
                    .arg(sc.muted).arg(humanSize(clientData.size()));

        int limit = clientData.size();
        if (html.size() + limit > kMaxHtmlSize)
            limit = qMax(0, kMaxHtmlSize - html.size());

        QString text;
        text.reserve(limit);
        for (int i = 0; i < limit; ++i) {
            char c = clientData[i];
            if (c == '<') text += "&lt;";
            else if (c == '>') text += "&gt;";
            else if (c == '&') text += "&amp;";
            else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                text += QChar(c);
            else
                text += QChar(0xB7);
        }
        html += QString("<span style='color:%1'>%2</span>\n\n").arg(sc.client, text);
    }

    bool truncated = html.size() > kMaxHtmlSize;

    if (!serverData.isEmpty() && !truncated) {
        html += QString("<span style='color:%1'>===== SERVER DATA (%2) =====</span>\n")
                    .arg(sc.muted).arg(humanSize(serverData.size()));

        int limit = serverData.size();
        if (html.size() + limit > kMaxHtmlSize)
            limit = qMax(0, kMaxHtmlSize - html.size());

        QString text;
        text.reserve(limit);
        for (int i = 0; i < limit; ++i) {
            char c = serverData[i];
            if (c == '<') text += "&lt;";
            else if (c == '>') text += "&gt;";
            else if (c == '&') text += "&amp;";
            else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                text += QChar(c);
            else
                text += QChar(0xB7);
        }
        html += QString("<span style='color:%1'>%2</span>\n").arg(sc.server, text);
        truncated = html.size() > kMaxHtmlSize;
    }

    if (truncated) {
        html += QString("<span style='color:%1'>[Stream truncated — %2 total]</span>\n")
                    .arg(sc.muted).arg(humanSize(totalPayload));
    }

    html += "</pre>";
    view->setHtml(html);
}

void StreamPanel::buildUdpViews(StreamTab &tab, const UdpStream &stream, int focusStoreIndex) {
    auto sc = colors();
    QString html = "<pre style='white-space: pre-wrap; word-wrap: break-word;'>";
    bool truncated = false;

    for (const auto &dg : stream.datagrams) {
        if (html.size() > kMaxHtmlSize) { truncated = true; break; }

        const QString &color = dg.fromClient ? sc.sideA : sc.sideB;
        QString dir = dg.fromClient ? "CLIENT" : "SERVER";
        bool isFocused = (focusStoreIndex >= 0 && dg.storeIndex == focusStoreIndex);

        html += QString("<a name='pkt_%1'></a>").arg(dg.storeIndex);
        html += QString("<span style='color:%1'>--- %2 [%3] %4 ---</span>\n")
                    .arg(sc.muted).arg(dir).arg(humanSize(dg.payload.size()))
                    .arg(dg.timestamp.toString("HH:mm:ss.zzz"));

        QString text;
        text.reserve(dg.payload.size());
        for (char c : dg.payload) {
            if (c == '<') text += "&lt;";
            else if (c == '>') text += "&gt;";
            else if (c == '&') text += "&amp;";
            else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                text += QChar(c);
            else
                text += QChar(0xB7);
        }

        if (isFocused)
            html += QString("<span style='color:%1; background:%2'>%3</span>\n").arg(color, sc.focus, text);
        else
            html += QString("<span style='color:%1'>%2</span>\n").arg(color, text);
    }

    if (truncated)
        html += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    html += "</pre>";
    tab.asciiView->setHtml(html);

    QString hexHtml = "<pre style='font-family: Consolas; font-size: 9pt;'>";
    truncated = false;
    for (const auto &dg : stream.datagrams) {
        if (hexHtml.size() > kMaxHtmlSize) { truncated = true; break; }
        QColor color(dg.fromClient ? sc.sideA : sc.sideB);
        QString dir = dg.fromClient ? "CLIENT" : "SERVER";
        hexHtml += QString("<a name='pkt_%1'></a>").arg(dg.storeIndex);
        hexHtml += QString("<span style='color:%1'>--- %2 (%3) ---</span>\n")
                       .arg(sc.muted).arg(dir).arg(humanSize(dg.payload.size()));
        hexHtml += formatHex(dg.payload, color);
        hexHtml += "\n";
    }
    if (truncated)
        hexHtml += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    hexHtml += "</pre>";
    tab.hexView->setHtml(hexHtml);

    if (focusStoreIndex >= 0) {
        tab.asciiView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
        tab.hexView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
    }

    {
        QByteArray clientData, serverData;
        for (const auto &dg : stream.datagrams) {
            if (dg.fromClient) clientData += dg.payload;
            else serverData += dg.payload;
        }
        qint64 totalPayload = clientData.size() + serverData.size();

        QString html = "<pre style='font-family: Consolas; font-size: 9pt;'>";
        bool truncated = false;

        if (!clientData.isEmpty()) {
            html += QString("<span style='color:%1'>===== CLIENT DATA (%2) =====</span>\n")
                        .arg(sc.muted).arg(humanSize(clientData.size()));
            int limit = clientData.size();
            if (html.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - html.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = clientData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            html += QString("<span style='color:%1'>%2</span>\n\n").arg(sc.sideA, text);
        }

        truncated = html.size() > kMaxHtmlSize;

        if (!serverData.isEmpty() && !truncated) {
            html += QString("<span style='color:%1'>===== SERVER DATA (%2) =====</span>\n")
                        .arg(sc.muted).arg(humanSize(serverData.size()));
            int limit = serverData.size();
            if (html.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - html.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = serverData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            html += QString("<span style='color:%1'>%2</span>\n").arg(sc.sideB, text);
            truncated = html.size() > kMaxHtmlSize;
        }

        if (truncated)
            html += QString("<span style='color:%1'>[Stream truncated — %2 total]</span>\n")
                        .arg(sc.muted).arg(humanSize(totalPayload));
        html += "</pre>";
        tab.rawView->setHtml(html);
    }
}

void StreamPanel::buildIcmpViews(StreamTab &tab, const IcmpConversation &conv, int focusStoreIndex) {
    auto sc = colors();
    QString html = "<pre style='white-space: pre-wrap; word-wrap: break-word;'>";
    bool truncated = false;

    for (const auto &entry : conv.entries) {
        if (html.size() > kMaxHtmlSize) { truncated = true; break; }

        const QString &color = entry.fromA ? sc.sideA : sc.sideB;
        QString side = entry.fromA ? conv.ipA : conv.ipB;
        bool isFocused = (focusStoreIndex >= 0 && entry.storeIndex == focusStoreIndex);

        html += QString("<a name='pkt_%1'></a>").arg(entry.storeIndex);
        html += QString("<span style='color:%1'>--- %2 Type=%3 Code=%4 [%5] %6 ---</span>\n")
                    .arg(sc.muted).arg(side).arg(entry.type).arg(entry.code)
                    .arg(humanSize(entry.payload.size()))
                    .arg(entry.timestamp.toString("HH:mm:ss.zzz"));

        QString text;
        text.reserve(entry.payload.size());
        for (char c : entry.payload) {
            if (c == '<') text += "&lt;";
            else if (c == '>') text += "&gt;";
            else if (c == '&') text += "&amp;";
            else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                text += QChar(c);
            else
                text += QChar(0xB7);
        }

        if (isFocused)
            html += QString("<span style='color:%1; background:%2'>%3</span>\n").arg(color, sc.focus, text);
        else
            html += QString("<span style='color:%1'>%2</span>\n").arg(color, text);
    }

    if (truncated)
        html += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    html += "</pre>";
    tab.asciiView->setHtml(html);

    QString hexHtml = "<pre style='font-family: Consolas; font-size: 9pt;'>";
    truncated = false;
    for (const auto &entry : conv.entries) {
        if (hexHtml.size() > kMaxHtmlSize) { truncated = true; break; }
        QColor color(entry.fromA ? sc.sideA : sc.sideB);
        QString side = entry.fromA ? conv.ipA : conv.ipB;
        hexHtml += QString("<a name='pkt_%1'></a>").arg(entry.storeIndex);
        hexHtml += QString("<span style='color:%1'>--- %2 Type=%3 Code=%4 ---</span>\n")
                       .arg(sc.muted).arg(side).arg(entry.type).arg(entry.code);
        hexHtml += formatHex(entry.payload, color);
        hexHtml += "\n";
    }
    if (truncated)
        hexHtml += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    hexHtml += "</pre>";
    tab.hexView->setHtml(hexHtml);

    if (focusStoreIndex >= 0) {
        tab.asciiView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
        tab.hexView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
    }

    {
        QByteArray sideAData, sideBData;
        for (const auto &entry : conv.entries) {
            if (entry.fromA) sideAData += entry.payload;
            else sideBData += entry.payload;
        }
        qint64 totalPayload = sideAData.size() + sideBData.size();

        QString rawHtml = "<pre style='font-family: Consolas; font-size: 9pt;'>";
        bool rawTruncated = false;

        if (!sideAData.isEmpty()) {
            rawHtml += QString("<span style='color:%1'>===== %2 (%3) =====</span>\n")
                           .arg(sc.muted, conv.ipA).arg(humanSize(sideAData.size()));
            int limit = sideAData.size();
            if (rawHtml.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - rawHtml.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = sideAData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            rawHtml += QString("<span style='color:%1'>%2</span>\n\n").arg(sc.sideA, text);
        }

        rawTruncated = rawHtml.size() > kMaxHtmlSize;

        if (!sideBData.isEmpty() && !rawTruncated) {
            rawHtml += QString("<span style='color:%1'>===== %2 (%3) =====</span>\n")
                           .arg(sc.muted, conv.ipB).arg(humanSize(sideBData.size()));
            int limit = sideBData.size();
            if (rawHtml.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - rawHtml.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = sideBData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            rawHtml += QString("<span style='color:%1'>%2</span>\n").arg(sc.sideB, text);
            rawTruncated = rawHtml.size() > kMaxHtmlSize;
        }

        if (rawTruncated)
            rawHtml += QString("<span style='color:%1'>[Stream truncated — %2 total]</span>\n")
                           .arg(sc.muted).arg(humanSize(totalPayload));
        rawHtml += "</pre>";
        tab.rawView->setHtml(rawHtml);
    }
}

void StreamPanel::buildIpViews(StreamTab &tab, const IpConversation &conv, int focusStoreIndex) {
    auto sc = colors();
    QString html = "<pre style='white-space: pre-wrap; word-wrap: break-word;'>";
    bool truncated = false;

    for (const auto &entry : conv.entries) {
        if (html.size() > kMaxHtmlSize) { truncated = true; break; }

        const QString &color = entry.fromA ? sc.sideA : sc.sideB;
        QString side = entry.fromA ? conv.ipA : conv.ipB;
        bool isFocused = (focusStoreIndex >= 0 && entry.storeIndex == focusStoreIndex);

        html += QString("<a name='pkt_%1'></a>").arg(entry.storeIndex);
        html += QString("<span style='color:%1'>--- %2 Proto=%3 [%4] %5 ---</span>\n")
                    .arg(sc.muted).arg(side).arg(entry.ipProtocol)
                    .arg(humanSize(entry.payload.size()))
                    .arg(entry.timestamp.toString("HH:mm:ss.zzz"));

        if (isFocused)
            html += QString("<span style='color:%1; background:%2'>[%3 bytes]</span>\n").arg(color, sc.focus).arg(entry.payload.size());
        else
            html += QString("<span style='color:%1'>[%2 bytes]</span>\n").arg(color).arg(entry.payload.size());
    }

    if (truncated)
        html += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    html += "</pre>";
    tab.asciiView->setHtml(html);

    QString hexHtml = "<pre style='font-family: Consolas; font-size: 9pt;'>";
    truncated = false;
    for (const auto &entry : conv.entries) {
        if (hexHtml.size() > kMaxHtmlSize) { truncated = true; break; }
        QColor color(entry.fromA ? sc.sideA : sc.sideB);
        QString side = entry.fromA ? conv.ipA : conv.ipB;
        hexHtml += QString("<a name='pkt_%1'></a>").arg(entry.storeIndex);
        hexHtml += QString("<span style='color:%1'>--- %2 Proto=%3 ---</span>\n")
                       .arg(sc.muted).arg(side).arg(entry.ipProtocol);
        hexHtml += formatHex(entry.payload, color);
        hexHtml += "\n";
    }
    if (truncated)
        hexHtml += QString("<span style='color:%1'>[Truncated]</span>").arg(sc.muted);
    hexHtml += "</pre>";
    tab.hexView->setHtml(hexHtml);

    if (focusStoreIndex >= 0) {
        tab.asciiView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
        tab.hexView->scrollToAnchor(QString("pkt_%1").arg(focusStoreIndex));
    }

    {
        QByteArray sideAData, sideBData;
        for (const auto &entry : conv.entries) {
            if (entry.fromA) sideAData += entry.payload;
            else sideBData += entry.payload;
        }
        qint64 totalPayload = sideAData.size() + sideBData.size();

        QString rawHtml = "<pre style='font-family: Consolas; font-size: 9pt;'>";
        bool rawTruncated = false;

        if (!sideAData.isEmpty()) {
            rawHtml += QString("<span style='color:%1'>===== %2 (%3) =====</span>\n")
                           .arg(sc.muted, conv.ipA).arg(humanSize(sideAData.size()));
            int limit = sideAData.size();
            if (rawHtml.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - rawHtml.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = sideAData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            rawHtml += QString("<span style='color:%1'>%2</span>\n\n").arg(sc.sideA, text);
        }

        rawTruncated = rawHtml.size() > kMaxHtmlSize;

        if (!sideBData.isEmpty() && !rawTruncated) {
            rawHtml += QString("<span style='color:%1'>===== %2 (%3) =====</span>\n")
                           .arg(sc.muted, conv.ipB).arg(humanSize(sideBData.size()));
            int limit = sideBData.size();
            if (rawHtml.size() + limit > kMaxHtmlSize)
                limit = qMax(0, kMaxHtmlSize - rawHtml.size());
            QString text;
            text.reserve(limit);
            for (int i = 0; i < limit; ++i) {
                char c = sideBData[i];
                if (c == '<') text += "&lt;";
                else if (c == '>') text += "&gt;";
                else if (c == '&') text += "&amp;";
                else if (c >= 32 || c == '\n' || c == '\r' || c == '\t')
                    text += QChar(c);
                else
                    text += QChar(0xB7);
            }
            rawHtml += QString("<span style='color:%1'>%2</span>\n").arg(sc.sideB, text);
            rawTruncated = rawHtml.size() > kMaxHtmlSize;
        }

        if (rawTruncated)
            rawHtml += QString("<span style='color:%1'>[Stream truncated — %2 total]</span>\n")
                           .arg(sc.muted).arg(humanSize(totalPayload));
        rawHtml += "</pre>";
        tab.rawView->setHtml(rawHtml);
    }
}

QString StreamPanel::formatHex(const QByteArray &data, const QColor &color) const {
    QString html;
    const int bytesPerLine = 16;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(data.constData());
    int len = data.size();
    auto sc = colors();

    for (int offset = 0; offset < len; offset += bytesPerLine) {
        int lineLen = qMin(bytesPerLine, len - offset);

        html += QString("<span style='color:%1'>%2</span>  ")
                    .arg(sc.muted).arg(offset, 8, 16, QChar('0'));

        QString hexPart, asciiPart;
        for (int i = 0; i < bytesPerLine; ++i) {
            if (i < lineLen) {
                hexPart += QString("%1 ").arg(bytes[offset + i], 2, 16, QChar('0'));
                char c = data[offset + i];
                if (c >= 32 && c < 127)
                    asciiPart += QChar(c);
                else
                    asciiPart += '.';
            } else {
                hexPart += "   ";
                asciiPart += ' ';
            }
            if (i == 7) hexPart += ' ';
        }

        html += QString("<span style='color:%1'>%2</span> <span style='color:%1'>%3</span>\n")
                    .arg(color.name(), hexPart, asciiPart);
    }

    return html;
}

QString StreamPanel::currentStreamName() const {
    if (m_streamTabs->count() == 0) return {};
    int tabIdx = m_streamTabs->currentIndex();
    auto it = m_tabToConv.find(tabIdx);
    if (it == m_tabToConv.end()) return {};
    return QString("stream_%1").arg(convLabel(it.value()).replace(' ', '_'));
}

void StreamPanel::saveStreamTo(const QString &path) {
    if (m_streamTabs->count() == 0) return;

    int tabIdx = m_streamTabs->currentIndex();
    auto it = m_tabToConv.find(tabIdx);
    if (it == m_tabToConv.end()) return;
    ConversationId id = it.value();

    auto indices = m_tracker->packetIndicesFor(id);
    if (indices.empty()) return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        Logger::instance().error("Stream save failed: " + file.errorString());
        QMessageBox::warning(this, "Save Error", file.errorString());
        return;
    }

    if (id.protocol == ConvProto::Tcp) {
        auto *s = m_tracker->tcp().streamAt(id.index);
        if (s) {
            for (const auto &seg : s->orderedSegments) {
                QString header = QString("--- %1 [%2 bytes] ---\n")
                                     .arg(seg.fromClient ? "CLIENT" : "SERVER")
                                     .arg(seg.payload.size());
                file.write(header.toUtf8());
                file.write(seg.payload);
                file.write("\n");
            }
        }
    } else if (id.protocol == ConvProto::Udp) {
        auto *s = m_tracker->udp().streamAt(id.index);
        if (s) {
            for (const auto &dg : s->datagrams) {
                QString header = QString("--- %1 [%2 bytes] ---\n")
                                     .arg(dg.fromClient ? "CLIENT" : "SERVER")
                                     .arg(dg.payload.size());
                file.write(header.toUtf8());
                file.write(dg.payload);
                file.write("\n");
            }
        }
    } else if (id.protocol == ConvProto::Icmp) {
        auto *c = m_tracker->icmp().conversationAt(id.index);
        if (c) {
            for (const auto &entry : c->entries) {
                QString header = QString("--- %1 Type=%2 Code=%3 [%4 bytes] ---\n")
                                     .arg(entry.fromA ? c->ipA : c->ipB)
                                     .arg(entry.type).arg(entry.code).arg(entry.payload.size());
                file.write(header.toUtf8());
                file.write(entry.payload);
                file.write("\n");
            }
        }
    }

    file.close();
    Logger::instance().info(QString("Stream saved to %1").arg(path));
}

void StreamPanel::onSaveStream() {
    if (m_streamTabs->count() == 0) return;

    int tabIdx = m_streamTabs->currentIndex();
    auto it = m_tabToConv.find(tabIdx);
    if (it == m_tabToConv.end()) return;
    ConversationId id = it.value();

    auto indices = m_tracker->packetIndicesFor(id);
    if (indices.empty()) return;

    QString path = QFileDialog::getSaveFileName(this, "Save Stream",
        QString("stream_%1.bin").arg(convLabel(id).replace(' ', '_')),
        "Binary files (*.bin);;Text files (*.txt);;All files (*)");
    if (path.isEmpty()) return;

    saveStreamTo(path);
}

void StreamPanel::onFilterStream() {
    if (m_streamTabs->count() == 0) return;

    int tabIdx = m_streamTabs->currentIndex();
    auto it = m_tabToConv.find(tabIdx);
    if (it == m_tabToConv.end()) return;

    QString filter = m_tracker->filterExprFor(it.value());
    if (!filter.isEmpty()) {
        Logger::instance().info("Stream filter applied: " + filter);
        emit filterRequested(filter);
    }
}
