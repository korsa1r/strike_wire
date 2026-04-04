#pragma once

#include <QWidget>
#include <QTableWidget>
#include <QTimer>
#include <QVector>
#include "rules/Rule.h"
#include "rules/RulesEngine.h"

class RulesPanel : public QWidget {
    Q_OBJECT
public:
    explicit RulesPanel(QWidget *parent = nullptr);

    void setRulesEngine(RulesEngine *engine) { m_engine = engine; }

    QVector<Rule> rules() const { return m_rules; }
    void setRules(const QVector<Rule> &rules);

public slots:
    void onAdd();
    void onRemove();
    void onEdit();
    void onMoveUp();
    void onMoveDown();

private slots:
    void onRefreshHitCounts();
    void syncToEngine();

private:
    void rebuildTable();
    QString actionDescription(const RuleAction &action) const;

    QTableWidget  *m_table    = nullptr;
    QTimer        *m_hitTimer = nullptr;

    QVector<Rule>  m_rules;
    RulesEngine   *m_engine   = nullptr;
};
