#include "HexViewWidget.h"
#include "settings/AppSettings.h"
#include <QFont>
#include <QTextCursor>
#include <cstring>

static const char kHexChars[256][3] = {
    "00","01","02","03","04","05","06","07","08","09","0a","0b","0c","0d","0e","0f",
    "10","11","12","13","14","15","16","17","18","19","1a","1b","1c","1d","1e","1f",
    "20","21","22","23","24","25","26","27","28","29","2a","2b","2c","2d","2e","2f",
    "30","31","32","33","34","35","36","37","38","39","3a","3b","3c","3d","3e","3f",
    "40","41","42","43","44","45","46","47","48","49","4a","4b","4c","4d","4e","4f",
    "50","51","52","53","54","55","56","57","58","59","5a","5b","5c","5d","5e","5f",
    "60","61","62","63","64","65","66","67","68","69","6a","6b","6c","6d","6e","6f",
    "70","71","72","73","74","75","76","77","78","79","7a","7b","7c","7d","7e","7f",
    "80","81","82","83","84","85","86","87","88","89","8a","8b","8c","8d","8e","8f",
    "90","91","92","93","94","95","96","97","98","99","9a","9b","9c","9d","9e","9f",
    "a0","a1","a2","a3","a4","a5","a6","a7","a8","a9","aa","ab","ac","ad","ae","af",
    "b0","b1","b2","b3","b4","b5","b6","b7","b8","b9","ba","bb","bc","bd","be","bf",
    "c0","c1","c2","c3","c4","c5","c6","c7","c8","c9","ca","cb","cc","cd","ce","cf",
    "d0","d1","d2","d3","d4","d5","d6","d7","d8","d9","da","db","dc","dd","de","df",
    "e0","e1","e2","e3","e4","e5","e6","e7","e8","e9","ea","eb","ec","ed","ee","ef",
    "f0","f1","f2","f3","f4","f5","f6","f7","f8","f9","fa","fb","fc","fd","fe","ff"
};

static const char kOffsetChars[] = "0123456789abcdef";

HexViewWidget::HexViewWidget(QWidget *parent) : QTextEdit(parent) {
    setReadOnly(true);
    auto &s = AppSettings::instance();
    setFont(QFont(s.monoFontFamily, s.monoFontSize));
    setLineWrapMode(QTextEdit::NoWrap);

    auto tc = AppSettings::currentColors();
    m_defaultFormat.setBackground(Qt::transparent);
    m_defaultFormat.setForeground(QColor(tc.text));

    m_highlightFormat.setBackground(QColor(tc.surface2));
    m_highlightFormat.setForeground(QColor(tc.yellow));
}

void HexViewWidget::setData(const QByteArray &data) {
    if (data == m_data) return;

    m_data = data;
    m_highlightStart = -1;
    m_highlightLength = 0;

    const auto *bytes = reinterpret_cast<const uint8_t *>(data.constData());
    int len = data.size();
    int lineCount = (len + kBytesPerLine - 1) / kBytesPerLine;

    QString text;
    text.reserve(lineCount * (kLineWidth + 1));

    char lineBuf[80];

    for (int i = 0; i < len; i += kBytesPerLine) {
        std::memset(lineBuf, ' ', sizeof(lineBuf));

        lineBuf[0] = kOffsetChars[(i >> 12) & 0xF];
        lineBuf[1] = kOffsetChars[(i >>  8) & 0xF];
        lineBuf[2] = kOffsetChars[(i >>  4) & 0xF];
        lineBuf[3] = kOffsetChars[ i        & 0xF];

        for (int j = 0; j < kBytesPerLine; ++j) {
            int pos = 6 + j * 3 + (j >= 8 ? 1 : 0);
            if (i + j < len) {
                uint8_t b = bytes[i + j];
                lineBuf[pos]     = kHexChars[b][0];
                lineBuf[pos + 1] = kHexChars[b][1];
            } else {
                lineBuf[pos]     = ' ';
                lineBuf[pos + 1] = ' ';
            }
        }

        int asciiStart = 56;
        int bytesThisLine = (std::min)(kBytesPerLine, len - i);
        for (int j = 0; j < bytesThisLine; ++j) {
            uint8_t b = bytes[i + j];
            lineBuf[asciiStart + j] = (b >= 32 && b < 127)
                                        ? static_cast<char>(b) : '.';
        }

        int lineLen = asciiStart + bytesThisLine;
        lineBuf[lineLen] = '\n';

        text += QString::fromLatin1(lineBuf, lineLen + 1);
    }

    setPlainText(text);
}

void HexViewWidget::highlightRange(size_t offset, size_t length) {
    if (m_data.isEmpty() || length == 0) return;

    if (m_highlightStart == static_cast<int>(offset) &&
        m_highlightLength == static_cast<int>(length))
        return;

    QTextCursor cursor(document());

    cursor.beginEditBlock();
    if (m_highlightStart >= 0) {
        applyFormatToRange(cursor, m_highlightStart, m_highlightLength, m_defaultFormat);
    }
    applyFormatToRange(cursor, static_cast<int>(offset), static_cast<int>(length),
                       m_highlightFormat);
    cursor.endEditBlock();

    m_highlightStart = static_cast<int>(offset);
    m_highlightLength = static_cast<int>(length);
}

void HexViewWidget::applyFormatToRange(QTextCursor &cursor, int offset, int length,
                                        const QTextCharFormat &fmt) {
    int end = offset + length;
    if (end > m_data.size()) end = m_data.size();

    int i = offset;
    while (i < end) {
        int line = i / kBytesPerLine;
        int colStart = i % kBytesPerLine;
        int colEnd = (std::min)(kBytesPerLine, end - line * kBytesPerLine);
        int count = colEnd - colStart;

        int hexStart = line * kLineWidth + 6 + colStart * 3 + (colStart >= 8 ? 1 : 0);
        int lastCol = colStart + count - 1;
        int hexEnd = line * kLineWidth + 6 + lastCol * 3 + (lastCol >= 8 ? 1 : 0) + 2;
        cursor.setPosition(hexStart);
        cursor.setPosition(hexEnd, QTextCursor::KeepAnchor);
        cursor.setCharFormat(fmt);

        int asciiStart = line * kLineWidth + 56 + colStart;
        cursor.setPosition(asciiStart);
        cursor.setPosition(asciiStart + count, QTextCursor::KeepAnchor);
        cursor.setCharFormat(fmt);

        i += count;
    }
}

void HexViewWidget::mousePressEvent(QMouseEvent *event) {
    QTextEdit::mousePressEvent(event);
    if (m_data.isEmpty()) return;

    QTextCursor cursor = cursorForPosition(event->pos());
    int charPos = cursor.position();
    int lineNum = charPos / kLineWidth;
    int colPos  = charPos % kLineWidth;
    int byteInLine = -1;

    if (colPos >= 6 && colPos < 55) {
        int adj = colPos - 6;
        if (adj >= 25) adj--;
        byteInLine = adj / 3;
    } else if (colPos >= 56 && colPos < 72) {
        byteInLine = colPos - 56;
    }

    if (byteInLine < 0 || byteInLine >= kBytesPerLine) return;
    int offset = lineNum * kBytesPerLine + byteInLine;
    if (offset >= 0 && offset < m_data.size())
        emit byteClicked(static_cast<size_t>(offset));
}
