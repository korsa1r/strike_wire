#include "StatsToolbar.h"
#include "ToolbarHelper.h"

StatsToolbar::StatsToolbar(QWidget *parent) : QToolBar("Stats", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_intervalCombo = new QComboBox(this);
    m_intervalCombo->addItem("1s",  1);
    m_intervalCombo->addItem("2s",  2);
    m_intervalCombo->addItem("5s",  5);
    m_intervalCombo->addItem("10s", 10);
    m_intervalCombo->setCurrentIndex(0);
    m_intervalCombo->setFixedWidth(70);
    m_intervalCombo->setToolTip("Time bucket size for throughput graph");

    m_resetBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/clear.svg"), "Reset Statistics");

    addWidget(m_intervalCombo);
    addSeparator();
    addWidget(m_resetBtn);

    connect(m_intervalCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int idx) {
        emit intervalChanged(m_intervalCombo->itemData(idx).toInt());
    });
    connect(m_resetBtn, &QToolButton::clicked, this, &StatsToolbar::resetClicked);
}
