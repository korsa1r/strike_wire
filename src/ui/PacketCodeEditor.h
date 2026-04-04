#pragma once

#include <QPlainTextEdit>
#include <QSyntaxHighlighter>
#include <QRegularExpression>
#include <QPainter>

class PacketSyntaxHighlighter : public QSyntaxHighlighter {
    Q_OBJECT
public:
    explicit PacketSyntaxHighlighter(QTextDocument *parent = nullptr);

protected:
    void highlightBlock(const QString &text) override;

private:
    enum BlockState {
        StateNone        = -1,
        StateHeader      = 0,
        StatePayloadHex  = 1,
        StatePayloadText = 2
    };

    struct Rule {
        QRegularExpression pattern;
        QTextCharFormat format;
    };

    void applyRules(const QString &text, const QVector<Rule> &rules);
    void highlightFieldLine(const QString &text);

    QVector<Rule> m_structuralRules;
    QVector<Rule> m_hexPayloadRules;
    QTextCharFormat m_textPayloadFormat;

    QTextCharFormat m_fieldNameFmt;
    QTextCharFormat m_fieldValueFmt;
    QTextCharFormat m_autoFmt;
    QTextCharFormat m_flagsFmt;
    QTextCharFormat m_directionFmt;
    QTextCharFormat m_numberFmt;
    QTextCharFormat m_commentFmt;

    QRegularExpression m_flagsPattern;
    QRegularExpression m_directionPattern;
    QRegularExpression m_autoPattern;
    QRegularExpression m_numberPattern;
    QRegularExpression m_hexPattern;
    QRegularExpression m_commentPattern;
};

class LineNumberArea;

class PacketCodeEditor : public QPlainTextEdit {
    Q_OBJECT
public:
    explicit PacketCodeEditor(QWidget *parent = nullptr);

    void lineNumberAreaPaintEvent(QPaintEvent *event);
    int lineNumberAreaWidth() const;

signals:
    void contentModified();

protected:
    void resizeEvent(QResizeEvent *event) override;

private slots:
    void updateLineNumberAreaWidth(int newBlockCount);
    void updateLineNumberArea(const QRect &rect, int dy);

private:
    QWidget *m_lineNumberArea;
    PacketSyntaxHighlighter *m_highlighter;
};

class LineNumberArea : public QWidget {
public:
    explicit LineNumberArea(PacketCodeEditor *editor)
        : QWidget(editor), m_editor(editor) {}

    QSize sizeHint() const override {
        return QSize(m_editor->lineNumberAreaWidth(), 0);
    }

protected:
    void paintEvent(QPaintEvent *event) override {
        m_editor->lineNumberAreaPaintEvent(event);
    }

private:
    PacketCodeEditor *m_editor;
};
