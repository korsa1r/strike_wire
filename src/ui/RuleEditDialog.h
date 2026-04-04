#pragma once

#include <QDialog>
#include <QComboBox>
#include <QLineEdit>
#include "rules/Rule.h"
#include "filter/CaptureFilter.h"
#include "FilterChipEdit.h"

class RuleEditDialog : public QDialog {
    Q_OBJECT
public:
    explicit RuleEditDialog(QWidget *parent = nullptr);
    explicit RuleEditDialog(const Rule &rule, QWidget *parent = nullptr);

    Rule rule() const;

private slots:
    void onActionTypeChanged(int idx);

private:
    void setupUi(const Rule *existing = nullptr);

    FilterChipEdit *m_filterChip   = nullptr;
    QComboBox      *m_actionCombo  = nullptr;
    QComboBox      *m_layerCombo   = nullptr;
    QComboBox      *m_fieldCombo   = nullptr;
    QLineEdit      *m_valueEdit    = nullptr;
    QWidget        *m_modifyGroup  = nullptr;
};
