#include "PacketCodeEditor.h"
#include "settings/AppSettings.h"

#include <QPainter>
#include <QTextBlock>

PacketSyntaxHighlighter::PacketSyntaxHighlighter(QTextDocument *parent)
    : QSyntaxHighlighter(parent) {

    auto tc = AppSettings::currentColors();

    QTextCharFormat commentFmt;
    commentFmt.setForeground(QColor(tc.overlay));
    commentFmt.setFontItalic(true);

    {
        QTextCharFormat fmt;
        fmt.setForeground(QColor(tc.red));
        fmt.setFontWeight(QFont::Bold);
        m_structuralRules.append({QRegularExpression(QStringLiteral(R"(@\w+)")), fmt});
    }

    {
        QTextCharFormat fmt;
        QColor purple(tc.accent);
        purple.setRed(qBound(0, purple.red() + 30, 255));
        purple.setBlue(qBound(0, purple.blue() + 15, 255));
        fmt.setForeground(purple);
        fmt.setFontWeight(QFont::Bold);
        m_structuralRules.append({QRegularExpression(QStringLiteral(R"(\b(IPv4|IPv6|TCP|UDP|ICMP|ICMPv6|HTTP|DNS|DHCP|FTP|SMTP|TLS|WebSocket|SMB2|SMB1|SSH|Payload)\b)")), fmt});
    }

    {
        QTextCharFormat fmt;
        fmt.setForeground(QColor(tc.subtext));
        fmt.setFontWeight(QFont::Bold);
        m_structuralRules.append({QRegularExpression(QStringLiteral(R"([\{\}])")), fmt});
    }

    {
        m_fieldNameFmt.setForeground(QColor(tc.accent));
    }

    {
        m_fieldValueFmt.setForeground(QColor(tc.text));
    }

    {
        QTextCharFormat fmt;
        QColor orange(tc.red);
        orange.setGreen(qBound(0, orange.green() + 40, 255));
        fmt.setForeground(orange);
        fmt.setFontItalic(true);
        m_autoFmt = fmt;
    }

    {
        QTextCharFormat fmt;
        QColor teal(tc.green);
        teal.setBlue(qBound(0, teal.blue() + 40, 255));
        fmt.setForeground(teal);
        fmt.setFontWeight(QFont::Bold);
        m_flagsFmt = fmt;
    }

    {
        QTextCharFormat fmt;
        QColor teal(tc.green);
        teal.setBlue(qBound(0, teal.blue() + 40, 255));
        fmt.setForeground(teal);
        m_directionFmt = fmt;
    }

    {
        m_numberFmt.setForeground(QColor(tc.yellow));
    }

    m_commentFmt = commentFmt;

    {
        QTextCharFormat fmt;
        fmt.setForeground(QColor(tc.green));
        m_hexPayloadRules.append({QRegularExpression(QStringLiteral(R"(\b[0-9a-fA-F]{2}\b)")), fmt});
    }
    m_hexPayloadRules.append({QRegularExpression(QStringLiteral(R"(//.*$)")), commentFmt});

    m_textPayloadFormat.setForeground(QColor(tc.text));

    m_flagsPattern = QRegularExpression(QStringLiteral(R"(\b(SYN|ACK|FIN|RST|PSH|URG|DF|MF|RSV|none)\b)"));
    m_directionPattern = QRegularExpression(QStringLiteral(R"(\b(inbound|outbound)\b)"));
    m_autoPattern = QRegularExpression(QStringLiteral(R"(\bauto\b)"));
    m_numberPattern = QRegularExpression(QStringLiteral(R"(\b\d+\b)"));
    m_hexPattern = QRegularExpression(QStringLiteral(R"(\b0x[0-9a-fA-F]+\b)"));
    m_commentPattern = QRegularExpression(QStringLiteral(R"(//.*$)"));
}

void PacketSyntaxHighlighter::applyRules(const QString &text, const QVector<Rule> &rules) {
    for (const auto &rule : rules) {
        QRegularExpressionMatchIterator it = rule.pattern.globalMatch(text);
        while (it.hasNext()) {
            QRegularExpressionMatch match = it.next();
            setFormat(match.capturedStart(), match.capturedLength(), rule.format);
        }
    }
}

void PacketSyntaxHighlighter::highlightFieldLine(const QString &text) {
    int colonIdx = text.indexOf(QLatin1Char(':'));
    if (colonIdx <= 0) {
        applyRules(text, m_structuralRules);
        return;
    }

    int nameStart = 0;
    while (nameStart < colonIdx && text[nameStart].isSpace())
        ++nameStart;

    setFormat(nameStart, colonIdx - nameStart, m_fieldNameFmt);

    int valueStart = colonIdx + 1;
    while (valueStart < text.length() && text[valueStart].isSpace())
        ++valueStart;

    if (valueStart >= text.length()) return;

    int valueLen = text.length() - valueStart;
    QString value = text.mid(valueStart, valueLen);

    setFormat(valueStart, valueLen, m_fieldValueFmt);

    {
        QRegularExpressionMatch m = m_autoPattern.match(value);
        if (m.hasMatch())
            setFormat(valueStart + m.capturedStart(), m.capturedLength(), m_autoFmt);
    }

    {
        QRegularExpressionMatchIterator it = m_flagsPattern.globalMatch(value);
        while (it.hasNext()) {
            QRegularExpressionMatch m = it.next();
            setFormat(valueStart + m.capturedStart(), m.capturedLength(), m_flagsFmt);
        }
    }

    {
        QRegularExpressionMatchIterator it = m_directionPattern.globalMatch(value);
        while (it.hasNext()) {
            QRegularExpressionMatch m = it.next();
            setFormat(valueStart + m.capturedStart(), m.capturedLength(), m_directionFmt);
        }
    }

    {
        QRegularExpressionMatchIterator it = m_hexPattern.globalMatch(value);
        while (it.hasNext()) {
            QRegularExpressionMatch m = it.next();
            setFormat(valueStart + m.capturedStart(), m.capturedLength(), m_numberFmt);
        }
    }

    {
        QRegularExpressionMatch m = m_commentPattern.match(text);
        if (m.hasMatch())
            setFormat(m.capturedStart(), m.capturedLength(), m_commentFmt);
    }
}

void PacketSyntaxHighlighter::highlightBlock(const QString &text) {
    if (text.isEmpty()) {
        setCurrentBlockState(previousBlockState());
        return;
    }

    QStringView sv(text);
    if (sv.trimmed().isEmpty()) {
        setCurrentBlockState(previousBlockState());
        return;
    }

    int prevState = previousBlockState();
    QString trimmed = text.trimmed();

    if (trimmed.endsWith(QLatin1Char('{'))) {
        QString sectionName = trimmed.left(trimmed.length() - 1).trimmed();
        setCurrentBlockState(sectionName == QStringLiteral("Payload")
                             ? StatePayloadHex : StateHeader);
        applyRules(text, m_structuralRules);
        return;
    }

    if (trimmed == QStringLiteral("}")) {
        setCurrentBlockState(StateNone);
        applyRules(text, m_structuralRules);
        return;
    }

    if (prevState == StatePayloadHex && trimmed == QStringLiteral("@text")) {
        setCurrentBlockState(StatePayloadText);
        applyRules(text, m_structuralRules);
        return;
    }

    setCurrentBlockState(prevState);

    switch (prevState) {
    case StatePayloadText:
        setFormat(0, text.length(), m_textPayloadFormat);
        break;
    case StatePayloadHex:
        applyRules(text, m_hexPayloadRules);
        break;
    case StateHeader:
        highlightFieldLine(text);
        break;
    default:
        applyRules(text, m_structuralRules);
        break;
    }
}

PacketCodeEditor::PacketCodeEditor(QWidget *parent)
    : QPlainTextEdit(parent) {

    auto &as = AppSettings::instance();
    QFont font(as.monoFontFamily, as.monoFontSize);
    font.setStyleHint(QFont::Monospace);
    setFont(font);

    auto tc = AppSettings::currentColors();
    QPalette p = palette();
    p.setColor(QPalette::Base, QColor(tc.base));
    p.setColor(QPalette::Text, QColor(tc.text));
    p.setColor(QPalette::Highlight, QColor(tc.surface1));
    p.setColor(QPalette::HighlightedText, QColor(tc.text));
    setPalette(p);

    setTabStopDistance(fontMetrics().horizontalAdvance(' ') * 4);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setContextMenuPolicy(Qt::NoContextMenu);

    m_lineNumberArea = new LineNumberArea(this);

    connect(this, &QPlainTextEdit::blockCountChanged,
            this, &PacketCodeEditor::updateLineNumberAreaWidth);
    connect(this, &QPlainTextEdit::updateRequest,
            this, &PacketCodeEditor::updateLineNumberArea);

    updateLineNumberAreaWidth(0);

    m_highlighter = new PacketSyntaxHighlighter(document());

    connect(document(), &QTextDocument::contentsChanged,
            this, &PacketCodeEditor::contentModified);
}

int PacketCodeEditor::lineNumberAreaWidth() const {
    int digits = 1;
    int max = qMax(1, blockCount());
    while (max >= 10) { max /= 10; ++digits; }
    return 8 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * digits + 8;
}

void PacketCodeEditor::updateLineNumberAreaWidth(int) {
    setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);
}

void PacketCodeEditor::updateLineNumberArea(const QRect &rect, int dy) {
    if (dy)
        m_lineNumberArea->scroll(0, dy);
    else
        m_lineNumberArea->update(0, rect.y(), m_lineNumberArea->width(), rect.height());

    if (rect.contains(viewport()->rect()))
        updateLineNumberAreaWidth(0);
}

void PacketCodeEditor::resizeEvent(QResizeEvent *event) {
    QPlainTextEdit::resizeEvent(event);
    QRect cr = contentsRect();
    m_lineNumberArea->setGeometry(QRect(cr.left(), cr.top(),
                                         lineNumberAreaWidth(), cr.height()));
}

void PacketCodeEditor::lineNumberAreaPaintEvent(QPaintEvent *event) {
    auto tc = AppSettings::currentColors();
    QPainter painter(m_lineNumberArea);
    painter.fillRect(event->rect(), QColor(tc.mantle));

    QTextBlock block = firstVisibleBlock();
    int blockNumber = block.blockNumber();
    int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
    int bottom = top + qRound(blockBoundingRect(block).height());

    while (block.isValid() && top <= event->rect().bottom()) {
        if (block.isVisible() && bottom >= event->rect().top()) {
            QString number = QString::number(blockNumber + 1);
            painter.setPen(QColor(tc.surface2));
            painter.drawText(0, top, m_lineNumberArea->width() - 4,
                             fontMetrics().height(), Qt::AlignRight, number);
        }

        block = block.next();
        top = bottom;
        bottom = top + qRound(blockBoundingRect(block).height());
        ++blockNumber;
    }
}
