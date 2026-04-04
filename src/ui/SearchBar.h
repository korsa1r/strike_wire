#pragma once

#include <QWidget>
#include <QLineEdit>
#include <QLabel>
#include <QToolButton>
#include <QTimer>

class SearchBar : public QWidget {
    Q_OBJECT
public:
    explicit SearchBar(QWidget *parent = nullptr);

    QLineEdit *searchEdit() const { return m_searchEdit; }

    void setResultCount(int current, int total);
    void clearResults();

signals:
    void searchTextChanged(const QString &text);
    void searchNext();
    void searchPrev();
    void closed();

private:
    QLineEdit   *m_searchEdit      = nullptr;
    QLabel      *m_searchCountLabel = nullptr;
    QTimer      *m_debounce        = nullptr;
};
