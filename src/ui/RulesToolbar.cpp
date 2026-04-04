#include "RulesToolbar.h"
#include "ToolbarHelper.h"

RulesToolbar::RulesToolbar(QWidget *parent) : QToolBar("Rules", parent) {
    setMovable(false);
    setIconSize(QSize(18, 18));

    m_addBtn     = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/add-rule.svg"),    "Add Rule");
    m_removeBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/remove-rule.svg"), "Remove Rule");
    m_editBtn    = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/edit-rule.svg"),   "Edit Rule");
    m_moveUpBtn  = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/move-up.svg"),     "Move Rule Up");
    m_moveDownBtn = ToolbarHelper::makeButton(this, QStringLiteral(":/icons/move-down.svg"),  "Move Rule Down");

    addWidget(m_addBtn);
    addWidget(m_removeBtn);
    addWidget(m_editBtn);
    addSeparator();
    addWidget(m_moveUpBtn);
    addWidget(m_moveDownBtn);

    connect(m_addBtn,      &QToolButton::clicked, this, &RulesToolbar::addClicked);
    connect(m_removeBtn,   &QToolButton::clicked, this, &RulesToolbar::removeClicked);
    connect(m_editBtn,     &QToolButton::clicked, this, &RulesToolbar::editClicked);
    connect(m_moveUpBtn,   &QToolButton::clicked, this, &RulesToolbar::moveUpClicked);
    connect(m_moveDownBtn, &QToolButton::clicked, this, &RulesToolbar::moveDownClicked);
}
