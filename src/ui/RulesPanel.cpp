#include "RulesPanel.h"
#include "RuleEditDialog.h"
#include "log/Logger.h"
#include <QVBoxLayout>
#include <QHeaderView>
#include <QCheckBox>

RulesPanel::RulesPanel(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);

    m_table = new QTableWidget(0, 4);
    m_table->setHorizontalHeaderLabels({"Enabled", "Filter", "Action", "Hits"});
    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(m_table, 1);

    m_hitTimer = new QTimer(this);
    m_hitTimer->setInterval(1000);
    connect(m_hitTimer, &QTimer::timeout, this, &RulesPanel::onRefreshHitCounts);
    m_hitTimer->start();

    connect(m_table, &QTableWidget::cellChanged, this, [this](int row, int col) {
        if (col == 0 && row >= 0 && row < m_rules.size()) {
            auto *item = m_table->item(row, 0);
            m_rules[row].enabled = (item->checkState() == Qt::Checked);
            syncToEngine();
        }
    });
}

QString RulesPanel::actionDescription(const RuleAction &action) const {
    switch (action.type) {
    case RuleActionType::Drop:
        return "DROP";
    case RuleActionType::Log:
        return "LOG";
    case RuleActionType::Modify:
        return QString("MODIFY %1.%2 = %3")
            .arg(action.targetLayer, action.targetField, action.newValue);
    }
    return "?";
}

void RulesPanel::rebuildTable() {
    m_table->blockSignals(true);
    m_table->setRowCount(m_rules.size());
    for (int i = 0; i < m_rules.size(); ++i) {
        const auto &rule = m_rules[i];

        auto *enableItem = new QTableWidgetItem;
        enableItem->setCheckState(rule.enabled ? Qt::Checked : Qt::Unchecked);
        m_table->setItem(i, 0, enableItem);

        m_table->setItem(i, 1, new QTableWidgetItem(rule.filterExpression));
        m_table->setItem(i, 2, new QTableWidgetItem(actionDescription(rule.action)));
        m_table->setItem(i, 3, new QTableWidgetItem(QString::number(rule.hitCount.load())));
    }
    m_table->blockSignals(false);
}

void RulesPanel::syncToEngine() {
    if (m_engine) m_engine->setRules(m_rules);
}

void RulesPanel::setRules(const QVector<Rule> &rules) {
    m_rules = rules;
    rebuildTable();
    syncToEngine();
}

void RulesPanel::onAdd() {
    RuleEditDialog dlg(this);
    if (dlg.exec() == QDialog::Accepted) {
        m_rules.append(dlg.rule());
        Logger::instance().info("Rule added: " + dlg.rule().filterExpression);
        rebuildTable();
        syncToEngine();
    }
}

void RulesPanel::onRemove() {
    int row = m_table->currentRow();
    if (row < 0 || row >= m_rules.size()) return;
    Logger::instance().info(QString("Rule removed at position %1").arg(row));
    m_rules.removeAt(row);
    rebuildTable();
    syncToEngine();
}

void RulesPanel::onEdit() {
    int row = m_table->currentRow();
    if (row < 0 || row >= m_rules.size()) return;
    RuleEditDialog dlg(m_rules[row], this);
    if (dlg.exec() == QDialog::Accepted) {
        m_rules[row] = dlg.rule();
        Logger::instance().info("Rule edited: " + dlg.rule().filterExpression);
        rebuildTable();
        syncToEngine();
    }
}

void RulesPanel::onMoveUp() {
    int row = m_table->currentRow();
    if (row <= 0 || row >= m_rules.size()) return;
    std::swap(m_rules[row], m_rules[row - 1]);
    rebuildTable();
    m_table->selectRow(row - 1);
    syncToEngine();
}

void RulesPanel::onMoveDown() {
    int row = m_table->currentRow();
    if (row < 0 || row >= m_rules.size() - 1) return;
    std::swap(m_rules[row], m_rules[row + 1]);
    rebuildTable();
    m_table->selectRow(row + 1);
    syncToEngine();
}

void RulesPanel::onRefreshHitCounts() {
    if (!m_engine) return;
    QVector<int> counts = m_engine->hitCounts();
    m_table->blockSignals(true);
    for (int i = 0; i < qMin(counts.size(), m_rules.size()); ++i) {
        auto *item = m_table->item(i, 3);
        if (item) item->setText(QString::number(counts[i]));
    }
    m_table->blockSignals(false);
}
