#pragma once

#include <QToolBar>
#include <QToolButton>
#include <QComboBox>

class ConsoleToolbar : public QToolBar {
    Q_OBJECT
public:
    explicit ConsoleToolbar(QWidget *parent = nullptr);

    QComboBox   *filterCombo()    const { return m_filterCombo; }
    QToolButton *autoScrollBtn()  const { return m_autoScrollBtn; }

signals:
    void filterLevelChanged(int index);
    void autoScrollToggled(bool on);

private:
    QComboBox   *m_filterCombo    = nullptr;
    QToolButton *m_autoScrollBtn  = nullptr;
};
