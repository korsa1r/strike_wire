#pragma once

#include <QDialog>
#include <QComboBox>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVector>
#include "filter/SavedFilter.h"

class FilterManagerDialog : public QDialog {
    Q_OBJECT
public:
    explicit FilterManagerDialog(const QVector<SavedFilter> &existing, QWidget *parent = nullptr);

    QVector<SavedFilter> filters() const { return m_filters; }

private:
    void refreshList();
    void onAdd();
    void onRemove();
    void onUpdate();
    void onFilterSelected(int row);
    void onItemChanged(QListWidgetItem *item);
    QComboBox    *m_filterCombo   = nullptr;
    QListWidget  *m_filterList    = nullptr;
    QComboBox    *m_typeCombo     = nullptr;
    QLineEdit    *m_nameEdit      = nullptr;
    QLineEdit    *m_expressionEdit = nullptr;
    QPushButton  *m_addBtn        = nullptr;
    QPushButton  *m_updateBtn     = nullptr;
    QPushButton  *m_removeBtn     = nullptr;

    QVector<SavedFilter> m_filters;
    bool m_updatingList = false;
};
