#pragma once

#include <QToolBar>
#include <QToolButton>

class RulesToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit RulesToolbar(QWidget *parent = nullptr);

signals:
    void addClicked();
    void removeClicked();
    void editClicked();
    void moveUpClicked();
    void moveDownClicked();

private:
    QToolButton *m_addBtn    = nullptr;
    QToolButton *m_removeBtn = nullptr;
    QToolButton *m_editBtn   = nullptr;
    QToolButton *m_moveUpBtn = nullptr;
    QToolButton *m_moveDownBtn = nullptr;
};
