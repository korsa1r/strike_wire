#include "FilterChipEdit.h"
#include "settings/AppSettings.h"

#include <QKeyEvent>
#include <QMessageBox>

FilterChipEdit::FilterChipEdit(const QStringList &keywords,
                               ValidatorFn validator,
                               QWidget *parent)
    : QWidget(parent), m_validator(std::move(validator))
{
    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    m_chip = new QPushButton(this);
    m_chip->setVisible(false);
    m_chip->setCursor(Qt::PointingHandCursor);
    m_chip->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    auto tc = AppSettings::currentColors();
    m_chip->setStyleSheet(QString(
        "QPushButton { background: %1; color: %2; border: none; border-radius: 10px; "
        "padding: 3px 10px; font-size: 11px; max-height: 18px; }"
        "QPushButton:hover { background: %3; }")
        .arg(tc.accent, tc.base, tc.sky));
    connect(m_chip, &QPushButton::clicked, this, &FilterChipEdit::removeChip);

    m_lineEdit = new FilterLineEdit(keywords, this);
    m_lineEdit->installEventFilter(this);

    layout->addWidget(m_chip, 0);
    layout->addWidget(m_lineEdit, 1);
}

QString FilterChipEdit::currentText() const {
    if (m_isCommitted)
        return m_committedText;
    return m_lineEdit->text().trimmed();
}

void FilterChipEdit::setFilterText(const QString &text) {
    if (text.isEmpty()) {
        removeChip();
        return;
    }
    m_committedText = text;
    m_isCommitted = true;
    m_chip->setText(text + " \u00D7");
    m_chip->setVisible(true);
    m_lineEdit->clear();
    m_lineEdit->setPlaceholderText(QString());
    emit filterCommitted(text);
}

void FilterChipEdit::setPlaceholderText(const QString &text) {
    m_placeholderText = text;
    m_lineEdit->setPlaceholderText(text);
}

void FilterChipEdit::setToolTip(const QString &tip) {
    m_lineEdit->setToolTip(tip);
}

void FilterChipEdit::setMinimumWidth(int w) {
    QWidget::setMinimumWidth(w);
}

void FilterChipEdit::setEditEnabled(bool enabled) {
    m_lineEdit->setEnabled(enabled);
    m_chip->setEnabled(enabled);
}

void FilterChipEdit::commitFilter() {
    QString text = m_lineEdit->text().trimmed();
    if (text.isEmpty()) return;

    if (m_validator) {
        QString errorMsg;
        if (!m_validator(text, errorMsg)) {
            QMessageBox::warning(window(), "Invalid Filter", errorMsg);
            return;
        }
    }

    m_committedText = text;
    m_isCommitted = true;
    m_chip->setText(text + " \u00D7");
    m_chip->setVisible(true);
    m_lineEdit->clear();
    m_lineEdit->setPlaceholderText(QString());
    emit filterCommitted(text);
}

void FilterChipEdit::removeChip() {
    m_isCommitted = false;
    m_committedText.clear();
    m_chip->setVisible(false);
    m_lineEdit->setPlaceholderText(m_placeholderText);
    m_lineEdit->setFocus();
    emit filterCommitted(QString());
}

void FilterChipEdit::revertChipToEdit() {
    QString text = m_committedText;
    m_isCommitted = false;
    m_committedText.clear();
    m_chip->setVisible(false);
    m_lineEdit->setPlaceholderText(m_placeholderText);
    m_lineEdit->setText(text);
    m_lineEdit->setFocus();
    m_lineEdit->setCursorPosition(text.length());
}

bool FilterChipEdit::eventFilter(QObject *obj, QEvent *event) {
    if (obj == m_lineEdit && event->type() == QEvent::KeyPress) {
        auto *ke = static_cast<QKeyEvent *>(event);
        if (ke->key() == Qt::Key_Backspace && m_lineEdit->text().isEmpty() && m_isCommitted) {
            revertChipToEdit();
            return true;
        }
        if ((ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter)
            && !m_lineEdit->text().trimmed().isEmpty()) {
            commitFilter();
            return true;
        }
    }
    return QWidget::eventFilter(obj, event);
}
