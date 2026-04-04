#pragma once

#include <QLineEdit>
#include <QListWidget>
#include <QStringList>
#include <QTimer>

class FilterLineEdit : public QLineEdit {
    Q_OBJECT
public:
    explicit FilterLineEdit(const QStringList &keywords, QWidget *parent = nullptr);
    ~FilterLineEdit() override;

protected:
    void keyPressEvent(QKeyEvent *event) override;
    void focusOutEvent(QFocusEvent *event) override;
    void focusInEvent(QFocusEvent *event) override;
    bool eventFilter(QObject *obj, QEvent *event) override;

private slots:
    void onTextEdited(const QString &text);
    void onDeferredHide();

private:
    enum class SuggestionContext {
        FieldOrProtocol,
        Operator,
        Value,
        BooleanOrClose,
    };

    struct TokenInfo {
        QString text;
        int     start = 0;
        int     end   = 0;
    };

    std::vector<TokenInfo> tokenizeInput(const QString &input) const;
    SuggestionContext detectContext(const std::vector<TokenInfo> &tokens, int cursorPos) const;
    QString currentPrefix(const std::vector<TokenInfo> &tokens, int cursorPos) const;
    int currentPrefixStart(const std::vector<TokenInfo> &tokens, int cursorPos) const;
    QStringList suggestionsFor(SuggestionContext ctx, const QString &prefix,
                               const std::vector<TokenInfo> &tokens, int cursorPos) const;

    void acceptSuggestion();
    void showPopup(const QStringList &matches);
    void hidePopup();
    void updateSuggestions();

    void rebuildPopupStyle();

    QStringList  m_keywords;
    QListWidget *m_popup = nullptr;
    QTimer      *m_hideTimer = nullptr;
    QString      m_popupStyle;
    bool         m_contextAware = false;

    static const QStringList s_protocols;
    static const QStringList s_fields;
    static const QStringList s_operators;
    static const QStringList s_logical;
    static const QStringList s_commonPorts;
};
