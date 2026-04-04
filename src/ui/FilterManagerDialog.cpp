#include "FilterManagerDialog.h"
#include "filter/CaptureFilter.h"
#include "settings/AppSettings.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QMessageBox>

FilterManagerDialog::FilterManagerDialog(const QVector<SavedFilter> &existing, QWidget *parent)
    : QDialog(parent), m_filters(existing)
{
    setWindowTitle(QStringLiteral("Filter Manager"));
    setMinimumWidth(560);
    setMinimumHeight(420);

    auto tc = AppSettings::currentColors();

    auto *mainLayout = new QVBoxLayout(this);

    m_filterCombo = new QComboBox;
    m_filterCombo->setPlaceholderText(QStringLiteral("Select a filter..."));

    auto *comboLayout = new QHBoxLayout;
    comboLayout->addWidget(new QLabel(QStringLiteral("Filters:")));
    comboLayout->addWidget(m_filterCombo, 1);
    mainLayout->addLayout(comboLayout);

    m_filterList = new QListWidget;
    m_filterList->setSelectionMode(QAbstractItemView::SingleSelection);
    mainLayout->addWidget(m_filterList, 1);

    auto *editGroup = new QGroupBox(QStringLiteral("Filter"));
    auto *editLayout = new QFormLayout(editGroup);

    m_typeCombo = new QComboBox;
    m_typeCombo->addItem(QStringLiteral("Capture"));
    m_typeCombo->addItem(QStringLiteral("Intercept"));
    editLayout->addRow(QStringLiteral("Type:"), m_typeCombo);

    m_nameEdit = new QLineEdit;
    m_nameEdit->setPlaceholderText(QStringLiteral("Filter name"));
    editLayout->addRow(QStringLiteral("Name:"), m_nameEdit);

    m_expressionEdit = new QLineEdit;
    m_expressionEdit->setPlaceholderText(QStringLiteral("e.g. tcp.port == 80 and http"));
    editLayout->addRow(QStringLiteral("Expression:"), m_expressionEdit);

    auto *btnRow = new QHBoxLayout;
    m_addBtn = new QPushButton(QStringLiteral("Add"));
    m_updateBtn = new QPushButton(QStringLiteral("Update"));
    m_removeBtn = new QPushButton(QStringLiteral("Remove"));
    m_updateBtn->setEnabled(false);
    m_removeBtn->setEnabled(false);
    btnRow->addWidget(m_addBtn);
    btnRow->addWidget(m_updateBtn);
    btnRow->addWidget(m_removeBtn);
    btnRow->addStretch();
    editLayout->addRow(btnRow);

    mainLayout->addWidget(editGroup);

    auto *dialogBtns = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto *applyBtn = dialogBtns->addButton(QStringLiteral("Apply"), QDialogButtonBox::AcceptRole);
    mainLayout->addWidget(dialogBtns);

    setStyleSheet(QString(
        "QDialog { background: %1; color: %2; }"
        "QGroupBox { border: 1px solid %3; border-radius: 4px; margin-top: 8px; padding-top: 14px; color: %2; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; }"
        "QListWidget { background: %4; color: %2; border: 1px solid %3; }"
        "QListWidget::item { padding: 3px; }"
        "QListWidget::item:selected { background: %3; }"
        "QLineEdit { background: %4; color: %2; border: 1px solid %3; border-radius: 3px; padding: 3px 6px; }"
        "QComboBox { background: %4; color: %2; border: 1px solid %3; border-radius: 3px; padding: 2px 6px; }"
        "QComboBox::drop-down { border: none; }"
        "QComboBox QAbstractItemView { background: %1; color: %2; selection-background-color: %3; }"
        "QPushButton { background: %3; color: %2; border: 1px solid %5; border-radius: 3px; padding: 4px 12px; }"
        "QPushButton:hover { background: %5; }"
        "QPushButton:disabled { color: %5; }"
        "QLabel { color: %2; }"
    ).arg(tc.base, tc.text, tc.surface0, tc.mantle, tc.surface1));

    applyBtn->setStyleSheet(QString(
        "QPushButton { background: %1; color: %2; font-weight: bold; }"
        "QPushButton:hover { background: %3; }"
    ).arg(tc.accent, tc.base, tc.mauve));

    refreshList();

    connect(m_filterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int idx) {
        if (idx >= 0 && idx < m_filters.size()) {
            m_filterList->setCurrentRow(idx);
            onFilterSelected(idx);
        }
    });

    connect(m_filterList, &QListWidget::currentRowChanged, this, &FilterManagerDialog::onFilterSelected);
    connect(m_filterList, &QListWidget::itemChanged, this, &FilterManagerDialog::onItemChanged);
    connect(m_addBtn, &QPushButton::clicked, this, &FilterManagerDialog::onAdd);
    connect(m_updateBtn, &QPushButton::clicked, this, &FilterManagerDialog::onUpdate);
    connect(m_removeBtn, &QPushButton::clicked, this, &FilterManagerDialog::onRemove);
    connect(dialogBtns, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(dialogBtns, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void FilterManagerDialog::refreshList() {
    m_updatingList = true;

    m_filterCombo->clear();
    m_filterList->clear();

    for (int i = 0; i < m_filters.size(); ++i) {
        const auto &f = m_filters[i];

        m_filterCombo->addItem(f.name);

        QString label = QString("[%1] %2: %3")
            .arg(f.type == FilterType::Capture ? QStringLiteral("Capture") : QStringLiteral("Intercept"))
            .arg(f.name, f.expression);

        auto *item = new QListWidgetItem(label);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(f.active ? Qt::Checked : Qt::Unchecked);
        item->setData(Qt::UserRole, i);
        m_filterList->addItem(item);
    }

    m_updatingList = false;
}

void FilterManagerDialog::onAdd() {
    QString name = m_nameEdit->text().trimmed();
    QString expr = m_expressionEdit->text().trimmed();

    if (name.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Validation"), QStringLiteral("Filter name cannot be empty."));
        return;
    }
    if (expr.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Validation"), QStringLiteral("Filter expression cannot be empty."));
        return;
    }

    CaptureFilter cf;
    if (!cf.compile(expr)) {
        QString err = cf.errorString().isEmpty()
            ? QStringLiteral("Invalid filter expression") : cf.errorString();
        QMessageBox::warning(this, QStringLiteral("Validation"), err);
        return;
    }

    SavedFilter f;
    f.name = name;
    f.expression = expr;
    f.type = m_typeCombo->currentIndex() == 0 ? FilterType::Capture : FilterType::Intercept;
    f.active = false;
    m_filters.append(std::move(f));

    refreshList();
    m_filterList->setCurrentRow(m_filters.size() - 1);
    m_nameEdit->clear();
    m_expressionEdit->clear();
}

void FilterManagerDialog::onRemove() {
    int row = m_filterList->currentRow();
    if (row < 0 || row >= m_filters.size()) return;

    m_filters.removeAt(row);
    refreshList();

    m_updateBtn->setEnabled(false);
    m_removeBtn->setEnabled(false);
    m_nameEdit->clear();
    m_expressionEdit->clear();
    m_typeCombo->setCurrentIndex(0);
}

void FilterManagerDialog::onUpdate() {
    int row = m_filterList->currentRow();
    if (row < 0 || row >= m_filters.size()) return;

    QString name = m_nameEdit->text().trimmed();
    QString expr = m_expressionEdit->text().trimmed();

    if (name.isEmpty() || expr.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Validation"), QStringLiteral("Name and expression cannot be empty."));
        return;
    }

    CaptureFilter cf;
    if (!cf.compile(expr)) {
        QString err = cf.errorString().isEmpty()
            ? QStringLiteral("Invalid filter expression") : cf.errorString();
        QMessageBox::warning(this, QStringLiteral("Validation"), err);
        return;
    }

    m_filters[row].name = name;
    m_filters[row].expression = expr;
    m_filters[row].type = m_typeCombo->currentIndex() == 0 ? FilterType::Capture : FilterType::Intercept;

    refreshList();
    m_filterList->setCurrentRow(row);
}

void FilterManagerDialog::onFilterSelected(int row) {
    bool valid = row >= 0 && row < m_filters.size();
    m_updateBtn->setEnabled(valid);
    m_removeBtn->setEnabled(valid);

    if (!valid) return;

    const auto &f = m_filters[row];
    m_nameEdit->setText(f.name);
    m_expressionEdit->setText(f.expression);
    m_typeCombo->setCurrentIndex(f.type == FilterType::Capture ? 0 : 1);

    if (m_filterCombo->currentIndex() != row)
        m_filterCombo->setCurrentIndex(row);
}

void FilterManagerDialog::onItemChanged(QListWidgetItem *item) {
    if (m_updatingList) return;

    int idx = item->data(Qt::UserRole).toInt();
    if (idx < 0 || idx >= m_filters.size()) return;

    m_filters[idx].active = (item->checkState() == Qt::Checked);
}

