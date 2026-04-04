#pragma once

#include <QTextEdit>
#include <QTextCharFormat>
#include <QByteArray>
#include <QMouseEvent>

class HexViewWidget : public QTextEdit {
    Q_OBJECT
public:
    explicit HexViewWidget(QWidget *parent = nullptr);
    void setData(const QByteArray &data);
    void highlightRange(size_t offset, size_t length);

signals:
    void byteClicked(size_t byteOffset);

protected:
    void mousePressEvent(QMouseEvent *event) override;

private:
    void applyFormatToRange(QTextCursor &cursor, int offset, int length,
                            const QTextCharFormat &fmt);

    static constexpr int kBytesPerLine = 16;
    static constexpr int kLineWidth = 73;

    QByteArray m_data;
    int m_highlightStart = -1;
    int m_highlightLength = 0;
    QTextCharFormat m_defaultFormat;
    QTextCharFormat m_highlightFormat;
};
