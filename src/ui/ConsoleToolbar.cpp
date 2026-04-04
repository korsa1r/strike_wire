#include "ConsoleToolbar.h"
#include "ToolbarHelper.h"

ConsoleToolbar::ConsoleToolbar(QWidget *parent) : QToolBar("Console", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_filterCombo = new QComboBox(this);
    m_filterCombo->addItem("All");
    m_filterCombo->addItem("Warnings+");
    m_filterCombo->addItem("Errors Only");
    m_filterCombo->setFixedWidth(120);

    m_autoScrollBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/auto-scroll.svg"), "Auto-scroll", true);
    m_autoScrollBtn->setChecked(true);

    addWidget(m_filterCombo);
    addSeparator();
    addWidget(m_autoScrollBtn);

    connect(m_filterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &ConsoleToolbar::filterLevelChanged);
    connect(m_autoScrollBtn, &QToolButton::toggled,
            this, &ConsoleToolbar::autoScrollToggled);
}
