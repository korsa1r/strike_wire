#pragma once

#include <QToolBar>
#include <QToolButton>
#include <QComboBox>

class StatsToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit StatsToolbar(QWidget *parent = nullptr);

    QToolButton *resetBtn()     const { return m_resetBtn; }
    QComboBox   *intervalCombo() const { return m_intervalCombo; }

signals:
    void resetClicked();
    void intervalChanged(int seconds);

private:
    QToolButton *m_resetBtn      = nullptr;
    QComboBox   *m_intervalCombo = nullptr;
};
