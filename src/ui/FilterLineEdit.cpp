#include "FilterLineEdit.h"
#include "settings/AppSettings.h"

#include <QKeyEvent>
#include <QFocusEvent>
#include <QApplication>
#include <QScrollBar>
#include <QScreen>

const QStringList FilterLineEdit::s_protocols = {
    "tcp", "udp", "dns", "http", "icmp", "icmpv6", "ipv4", "ipv6",
    "dhcp", "ftp", "smtp", "websocket", "tls", "https"
};
const QStringList FilterLineEdit::s_fields = {
    "ip.src", "ip.dst",
    "tcp.port", "tcp.srcport", "tcp.dstport",
    "udp.port", "udp.srcport", "udp.dstport"
};
const QStringList FilterLineEdit::s_operators = {
    "==", "!=", "<", ">", "<=", ">="
};
const QStringList FilterLineEdit::s_logical = {
    "and", "not"
};
const QStringList FilterLineEdit::s_commonPorts = {
    "80", "443", "53", "22", "8080", "8443", "3389", "21", "25", "110"
};

FilterLineEdit::FilterLineEdit(const QStringList &keywords, QWidget *parent)
    : QLineEdit(parent), m_keywords(keywords)
{
    m_contextAware = keywords.contains("ip.src") || keywords.contains("ip.dst");

    m_popup = new QListWidget;
    m_popup->setWindowFlags(Qt::Tool | Qt::FramelessWindowHint
                            | Qt::WindowStaysOnTopHint
                            | Qt::NoDropShadowWindowHint);
    m_popup->setAttribute(Qt::WA_ShowWithoutActivating, true);
    m_popup->setFocusPolicy(Qt::NoFocus);
    m_popup->setMouseTracking(true);
    m_popup->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_popup->installEventFilter(this);

    rebuildPopupStyle();
    m_popup->setStyleSheet(m_popupStyle);

    m_hideTimer = new QTimer(this);
    m_hideTimer->setSingleShot(true);
    m_hideTimer->setInterval(150);
    connect(m_hideTimer, &QTimer::timeout, this, &FilterLineEdit::onDeferredHide);

    connect(this, &QLineEdit::textEdited, this, &FilterLineEdit::onTextEdited);
    connect(m_popup, &QListWidget::itemClicked, this, [this]{
        m_hideTimer->stop();
        acceptSuggestion();
        setFocus();
    });

    connect(&AppSettings::instance(), &AppSettings::settingsChanged, this, [this]() {
        rebuildPopupStyle();
        m_popup->setStyleSheet(m_popupStyle);
    });
}

void FilterLineEdit::rebuildPopupStyle() {
    auto tc = AppSettings::currentColors();
    m_popupStyle = QString(
        "QListWidget { background: %1; border: 1px solid %2; color: %3; }"
        "QListWidget::item { padding: 2px 6px; }"
        "QListWidget::item:selected { background: %4; color: %5; }"
        "QListWidget::item:hover { background: %2; }")
        .arg(tc.surface0, tc.surface1, tc.text, tc.accent, tc.base);
}

FilterLineEdit::~FilterLineEdit() {
    if (!m_popup->parent())
        delete m_popup;
}

std::vector<FilterLineEdit::TokenInfo> FilterLineEdit::tokenizeInput(const QString &input) const {
    std::vector<TokenInfo> tokens;
    int i = 0;
    int len = input.length();

    while (i < len) {
        if (input[i].isSpace()) { ++i; continue; }

        if (input[i] == '(' || input[i] == ')') {
            tokens.push_back({QString(input[i]), i, i + 1});
            ++i; continue;
        }

        if (i + 1 < len) {
            QString two = input.mid(i, 2);
            if (two == "==" || two == "!=" || two == "<=" || two == ">=") {
                tokens.push_back({two, i, i + 2});
                i += 2; continue;
            }
        }
        if (input[i] == '<' || input[i] == '>') {
            tokens.push_back({QString(input[i]), i, i + 1});
            ++i; continue;
        }

        if (input[i].isLetterOrNumber() || input[i] == '.' || input[i] == ':' || input[i] == '_') {
            int start = i;
            while (i < len && (input[i].isLetterOrNumber() || input[i] == '.' || input[i] == ':' || input[i] == '_'))
                ++i;
            tokens.push_back({input.mid(start, i - start), start, i});
            continue;
        }

        ++i;
    }

    return tokens;
}

FilterLineEdit::SuggestionContext FilterLineEdit::detectContext(
    const std::vector<TokenInfo> &tokens, int cursorPos) const
{
    if (tokens.empty())
        return SuggestionContext::FieldOrProtocol;

    int prevIdx = -1;
    for (int i = 0; i < static_cast<int>(tokens.size()); ++i) {
        if (tokens[i].start < cursorPos)
            prevIdx = i;
    }

    if (prevIdx < 0)
        return SuggestionContext::FieldOrProtocol;

    const TokenInfo &prev = tokens[prevIdx];
    bool insideToken = (cursorPos > prev.start && cursorPos <= prev.end);

    QString prevText = prev.text.toLower();

    if (insideToken && prevIdx > 0) {
        QString beforeText = tokens[prevIdx - 1].text.toLower();
        if (beforeText == "and" || beforeText == "or" || beforeText == "not" || beforeText == "(")
            return SuggestionContext::FieldOrProtocol;
        if (s_fields.contains(beforeText))
            return SuggestionContext::Operator;
        if (s_operators.contains(beforeText))
            return SuggestionContext::Value;
        return SuggestionContext::BooleanOrClose;
    }

    if (insideToken) {
        return SuggestionContext::FieldOrProtocol;
    }

    if (prevText == "and" || prevText == "or" || prevText == "not" || prevText == "(")
        return SuggestionContext::FieldOrProtocol;

    if (s_fields.contains(prevText))
        return SuggestionContext::Operator;

    if (s_operators.contains(prevText))
        return SuggestionContext::Value;

    return SuggestionContext::BooleanOrClose;
}

QString FilterLineEdit::currentPrefix(const std::vector<TokenInfo> &tokens, int cursorPos) const {
    for (auto it = tokens.rbegin(); it != tokens.rend(); ++it) {
        if (cursorPos > it->start && cursorPos <= it->end)
            return text().mid(it->start, cursorPos - it->start).toLower();
    }
    return {};
}

int FilterLineEdit::currentPrefixStart(const std::vector<TokenInfo> &tokens, int cursorPos) const {
    for (auto it = tokens.rbegin(); it != tokens.rend(); ++it) {
        if (cursorPos > it->start && cursorPos <= it->end)
            return it->start;
    }
    return cursorPos;
}

QStringList FilterLineEdit::suggestionsFor(SuggestionContext ctx, const QString &prefix,
                                            const std::vector<TokenInfo> &tokens, int cursorPos) const
{
    QStringList candidates;

    switch (ctx) {
        case SuggestionContext::FieldOrProtocol:
            candidates << s_protocols << s_fields << "not" << "(";
            break;

        case SuggestionContext::Operator:
            candidates << s_operators;
            break;

        case SuggestionContext::Value: {
            for (int i = static_cast<int>(tokens.size()) - 1; i >= 0; --i) {
                if (tokens[i].end <= cursorPos || (cursorPos > tokens[i].start && cursorPos <= tokens[i].end)) {
                    for (int j = i - 1; j >= 0; --j) {
                        QString fieldText = tokens[j].text.toLower();
                        if (fieldText.contains("port")) {
                            candidates << s_commonPorts;
                            break;
                        }
                        if (s_fields.contains(fieldText) || s_operators.contains(fieldText))
                            break;
                    }
                    break;
                }
            }
            break;
        }

        case SuggestionContext::BooleanOrClose:
            candidates << "and" << "or" << ")";
            break;
    }

    if (prefix.isEmpty())
        return candidates;

    QStringList filtered;
    for (const auto &c : candidates) {
        if (c.startsWith(prefix, Qt::CaseInsensitive) && c.toLower() != prefix)
            filtered.append(c);
    }
    return filtered;
}

void FilterLineEdit::updateSuggestions() {
    if (m_contextAware) {
        auto tokens = tokenizeInput(text());
        int cursor = cursorPosition();
        auto ctx = detectContext(tokens, cursor);
        QString prefix = currentPrefix(tokens, cursor);

        QStringList matches = suggestionsFor(ctx, prefix, tokens, cursor);

        if (matches.isEmpty()) {
            hidePopup();
            return;
        }
        showPopup(matches);
    } else {
        const QString &t = text();
        int pos = cursorPosition();
        int start = pos;
        while (start > 0 && t[start - 1] != ' ')
            --start;
        QString token = t.mid(start, pos - start);

        if (token.isEmpty()) {
            hidePopup();
            return;
        }

        QStringList matches;
        for (const auto &kw : m_keywords) {
            if (kw.startsWith(token, Qt::CaseInsensitive) && kw != token)
                matches.append(kw);
        }

        if (matches.isEmpty()) {
            hidePopup();
            return;
        }
        showPopup(matches);
    }
}

void FilterLineEdit::onTextEdited(const QString &) {
    m_hideTimer->stop();
    updateSuggestions();
}

void FilterLineEdit::showPopup(const QStringList &matches) {
    m_hideTimer->stop();

    QWidget *win = window();
    if (m_popup->parentWidget() != win) {
        m_popup->setParent(win);
        m_popup->setWindowFlags(Qt::Tool | Qt::FramelessWindowHint
                                | Qt::WindowStaysOnTopHint
                                | Qt::NoDropShadowWindowHint);
        m_popup->setAttribute(Qt::WA_ShowWithoutActivating, true);
        m_popup->setFocusPolicy(Qt::NoFocus);
        m_popup->setMouseTracking(true);
        m_popup->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        m_popup->installEventFilter(this);
        m_popup->setStyleSheet(m_popupStyle);
    }

    m_popup->clear();
    m_popup->addItems(matches);
    m_popup->setCurrentRow(0);

    QPoint global = mapToGlobal(QPoint(0, height()));

    int rowH = m_popup->sizeHintForRow(0);
    if (rowH <= 0) rowH = fontMetrics().height() + 6;

    int h = qMin(250, static_cast<int>(matches.size()) * rowH
                      + m_popup->frameWidth() * 2 + 4);
    int w = qMax(width(), 200);

    m_popup->setGeometry(global.x(), global.y(), w, h);

    if (!m_popup->isVisible())
        m_popup->show();
    m_popup->raise();
}

void FilterLineEdit::hidePopup() {
    m_hideTimer->stop();
    if (m_popup->isVisible())
        m_popup->hide();
}

void FilterLineEdit::onDeferredHide() {
    QWidget *focused = QApplication::focusWidget();
    if (focused == this)
        return;
    if (m_popup->underMouse())
        return;
    hidePopup();
}

void FilterLineEdit::acceptSuggestion() {
    auto *item = m_popup->currentItem();
    if (!item) return;

    QString replacement = item->text();

    if (m_contextAware) {
        auto tokens = tokenizeInput(text());
        int cursor = cursorPosition();
        int start = currentPrefixStart(tokens, cursor);
        int end = cursor;

        QString t = text();
        t.replace(start, end - start, replacement);

        int newCursor = start + replacement.length();
        if (newCursor < t.length() && t[newCursor] != ' ')
            t.insert(newCursor, ' ');
        newCursor++;

        setText(t);
        setCursorPosition(qMin(newCursor, t.length()));
    } else {
        const QString &t = text();
        int pos = cursorPosition();
        int start = pos;
        while (start > 0 && t[start - 1] != ' ')
            --start;

        QString newText = text();
        newText.replace(start, pos - start, replacement);
        setText(newText);
        setCursorPosition(start + replacement.length());
    }

    hidePopup();
}

void FilterLineEdit::keyPressEvent(QKeyEvent *event) {
    if (m_popup->isVisible()) {
        switch (event->key()) {
            case Qt::Key_Down:
                m_popup->setCurrentRow(
                    qMin(m_popup->currentRow() + 1, m_popup->count() - 1));
                return;
            case Qt::Key_Up:
                m_popup->setCurrentRow(qMax(m_popup->currentRow() - 1, 0));
                return;
            case Qt::Key_Tab:
                acceptSuggestion();
                return;
            case Qt::Key_Return:
            case Qt::Key_Enter:
                hidePopup();
                break;
            case Qt::Key_Escape:
                hidePopup();
                return;
            default:
                break;
        }
    }
    QLineEdit::keyPressEvent(event);
}

void FilterLineEdit::focusInEvent(QFocusEvent *event) {
    QLineEdit::focusInEvent(event);
    if (!text().isEmpty())
        updateSuggestions();
}

void FilterLineEdit::focusOutEvent(QFocusEvent *event) {
    QLineEdit::focusOutEvent(event);
    m_hideTimer->start();
}

bool FilterLineEdit::eventFilter(QObject *obj, QEvent *event) {
    if (obj == m_popup) {
        if (event->type() == QEvent::KeyPress) {
            auto *ke = static_cast<QKeyEvent *>(event);
            keyPressEvent(ke);
            return true;
        }
        if (event->type() == QEvent::Enter) {
            m_hideTimer->stop();
        }
        if (event->type() == QEvent::MouseButtonPress ||
            event->type() == QEvent::MouseButtonRelease) {
            m_hideTimer->stop();
        }
    }
    return QLineEdit::eventFilter(obj, event);
}
