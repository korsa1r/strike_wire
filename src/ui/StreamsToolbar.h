#pragma once

#include <QToolBar>
#include <QToolButton>

class StreamsToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit StreamsToolbar(QWidget *parent = nullptr);

    QToolButton *searchBtn() const { return m_searchBtn; }

signals:
    void searchClicked();

private:
    QToolButton *m_searchBtn = nullptr;
};
