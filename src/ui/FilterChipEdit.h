#pragma once

#include <QWidget>
#include <QPushButton>
#include <QHBoxLayout>
#include <functional>
#include "FilterLineEdit.h"

class FilterChipEdit : public QWidget {
    Q_OBJECT
public:
    using ValidatorFn = std::function<bool(const QString &filter, QString &errorMsg)>;

    explicit FilterChipEdit(const QStringList &keywords,
                            ValidatorFn validator = nullptr,
                            QWidget *parent = nullptr);

    QString currentText() const;
    void setFilterText(const QString &text);
    void setPlaceholderText(const QString &text);
    void setToolTip(const QString &tip);
    void setMinimumWidth(int w);
    void setEditEnabled(bool enabled);

signals:
    void filterCommitted(const QString &text);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private:
    void commitFilter();
    void removeChip();
    void revertChipToEdit();

    FilterLineEdit *m_lineEdit = nullptr;
    QPushButton    *m_chip     = nullptr;
    ValidatorFn     m_validator;
    QString         m_committedText;
    QString         m_placeholderText;
    bool            m_isCommitted = false;
};
