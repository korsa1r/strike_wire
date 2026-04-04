#include "RuleEditDialog.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QDialogButtonBox>

RuleEditDialog::RuleEditDialog(QWidget *parent) : QDialog(parent) {
    setupUi();
}

RuleEditDialog::RuleEditDialog(const Rule &rule, QWidget *parent) : QDialog(parent) {
    setupUi(&rule);
}

void RuleEditDialog::setupUi(const Rule *existing) {
    setWindowTitle(existing ? "Edit Rule" : "Add Rule");
    setMinimumWidth(400);

    auto *layout = new QVBoxLayout(this);

    auto *filterRow = new QHBoxLayout;
    filterRow->addWidget(new QLabel("Match Filter:"));
    QStringList keywords = {
        "tcp", "udp", "dns", "http", "icmp", "ipv4", "ipv6",
        "ip.src", "ip.dst", "tcp.port", "udp.port", "==",
        "and", "or", "not"
    };
    m_filterChip = new FilterChipEdit(keywords,
        [](const QString &filter, QString &errorMsg) -> bool {
            CaptureFilter cf;
            if (!cf.compile(filter)) {
                errorMsg = cf.errorString().isEmpty()
                    ? "Invalid filter expression" : cf.errorString();
                return false;
            }
            return true;
        });
    m_filterChip->setPlaceholderText("e.g. tcp and ip.dst == 10.0.0.1");
    filterRow->addWidget(m_filterChip, 1);
    layout->addLayout(filterRow);

    auto *actionRow = new QHBoxLayout;
    actionRow->addWidget(new QLabel("Action:"));
    m_actionCombo = new QComboBox;
    m_actionCombo->addItem("Modify");
    m_actionCombo->addItem("Drop");
    m_actionCombo->addItem("Log");
    actionRow->addWidget(m_actionCombo);
    layout->addLayout(actionRow);

    m_modifyGroup = new QWidget;
    auto *modifyLayout = new QVBoxLayout(m_modifyGroup);
    modifyLayout->setContentsMargins(0, 0, 0, 0);

    auto *layerRow = new QHBoxLayout;
    layerRow->addWidget(new QLabel("Layer:"));
    m_layerCombo = new QComboBox;
    m_layerCombo->addItems({"IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS", "HTTP"});
    layerRow->addWidget(m_layerCombo);
    modifyLayout->addLayout(layerRow);

    auto *fieldRow = new QHBoxLayout;
    fieldRow->addWidget(new QLabel("Field:"));
    m_fieldCombo = new QComboBox;
    m_fieldCombo->setEditable(true);
    m_fieldCombo->addItems({
        "Source IP", "Destination IP", "TTL", "Type of Service",
        "Source Port", "Destination Port", "Window Size",
        "Flags", "Hop Limit", "Type", "Code"
    });
    fieldRow->addWidget(m_fieldCombo);
    modifyLayout->addLayout(fieldRow);

    auto *valueRow = new QHBoxLayout;
    valueRow->addWidget(new QLabel("Value:"));
    m_valueEdit = new QLineEdit;
    valueRow->addWidget(m_valueEdit);
    modifyLayout->addLayout(valueRow);

    layout->addWidget(m_modifyGroup);

    connect(m_actionCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &RuleEditDialog::onActionTypeChanged);

    if (existing) {
        m_filterChip->setFilterText(existing->filterExpression);
        m_actionCombo->setCurrentIndex(static_cast<int>(existing->action.type));
        m_layerCombo->setCurrentText(existing->action.targetLayer);
        m_fieldCombo->setCurrentText(existing->action.targetField);
        m_valueEdit->setText(existing->action.newValue);
    }

    onActionTypeChanged(m_actionCombo->currentIndex());

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}

void RuleEditDialog::onActionTypeChanged(int idx) {
    m_modifyGroup->setVisible(idx == 0);
}

Rule RuleEditDialog::rule() const {
    Rule r;
    r.enabled = true;
    r.filterExpression = m_filterChip->currentText();
    r.compiledFilter.compile(r.filterExpression);
    r.action.type = static_cast<RuleActionType>(m_actionCombo->currentIndex());
    r.action.targetLayer = m_layerCombo->currentText();
    r.action.targetField = m_fieldCombo->currentText();
    r.action.newValue = m_valueEdit->text();
    return r;
}
