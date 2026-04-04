#pragma once

#include <QToolButton>
#include <QIcon>
#include <QString>
#include <QWidget>

namespace ToolbarHelper {

inline QToolButton *makeButton(QWidget *parent, const QString &icon,
                               const QString &tip,
                               bool checkable = false, bool enabled = true)
{
    auto *btn = new QToolButton(parent);
    btn->setIcon(QIcon(icon));
    btn->setToolTip(tip);
    btn->setCheckable(checkable);
    btn->setEnabled(enabled);
    return btn;
}

}
