#include "ConsolePanel.h"
#include "settings/AppSettings.h"

#include <QVBoxLayout>
#include <QScrollBar>

ConsolePanel::ConsolePanel(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto tc = AppSettings::currentColors();
    auto &as = AppSettings::instance();

    m_droppedLabel = new QLabel(this);
    m_droppedLabel->setStyleSheet(
        QString("QLabel { background: %1; color: %2; padding: 2px 6px; }")
            .arg(tc.surface0, tc.yellow));
    m_droppedLabel->hide();
    layout->addWidget(m_droppedLabel);

    m_textEdit = new QTextEdit;
    m_textEdit->setReadOnly(true);
    m_textEdit->setFont(QFont(as.monoFontFamily, as.monoFontSize));
    m_textEdit->setStyleSheet(
        QString("QTextEdit { background: %1; color: %2; border: none; "
                "selection-background-color: %3; }")
            .arg(tc.mantle, tc.text, tc.surface0));
    layout->addWidget(m_textEdit, 1);

    connect(&Logger::instance(), &Logger::entryLogged,
            this, &ConsolePanel::onEntryLogged, Qt::QueuedConnection);

    connect(&AppSettings::instance(), &AppSettings::settingsChanged, this, [this]() {
        auto tc = AppSettings::currentColors();
        m_droppedLabel->setStyleSheet(
            QString("QLabel { background: %1; color: %2; padding: 2px 6px; }")
                .arg(tc.surface0, tc.yellow));
        m_textEdit->setStyleSheet(
            QString("QTextEdit { background: %1; color: %2; border: none; "
                    "selection-background-color: %3; }")
                .arg(tc.mantle, tc.text, tc.surface0));
        m_textEdit->clear();
        for (const auto &entry : m_entries) {
            if (passesFilter(entry.level))
                appendEntryToDisplay(entry);
        }
    });
}

void ConsolePanel::onEntryLogged(LogEntry entry) {
    if (m_entries.size() >= kMaxEntries) {
        m_entries.removeFirst();
        ++m_droppedCount;
        m_droppedLabel->setText(
            QString("%1 log entries dropped").arg(m_droppedCount));
        m_droppedLabel->show();
    }
    m_entries.append(entry);

    if (passesFilter(entry.level))
        appendEntryToDisplay(entry);
}

void ConsolePanel::setFilterLevel(int index) {
    m_filterLevel = index;
    m_textEdit->clear();
    for (const auto &entry : m_entries) {
        if (passesFilter(entry.level))
            appendEntryToDisplay(entry);
    }
}

void ConsolePanel::setAutoScroll(bool on) {
    m_autoScroll = on;
}

void ConsolePanel::clear() {
    m_entries.clear();
    m_textEdit->clear();
    m_droppedCount = 0;
    m_droppedLabel->hide();
}

bool ConsolePanel::passesFilter(LogLevel level) const {
    switch (m_filterLevel) {
    case 1: return level == LogLevel::Warn || level == LogLevel::Error;
    case 2: return level == LogLevel::Error;
    default: return true;
    }
}

void ConsolePanel::appendEntryToDisplay(const LogEntry &entry) {
    auto tc = AppSettings::currentColors();
    QString timestamp = entry.timestamp.toString("HH:mm:ss.zzz");
    QString color;
    QString levelTag;

    switch (entry.level) {
    case LogLevel::Info:
        color = tc.green;
        levelTag = "INFO";
        break;
    case LogLevel::Warn:
        color = tc.yellow;
        levelTag = "WARN";
        break;
    case LogLevel::Error:
        color = tc.red;
        levelTag = "ERROR";
        break;
    }

    QString html = QString(
        "<span style=\"color:%1;\">%2</span> "
        "<span style=\"color:%3; font-weight:bold;\">[%4]</span> "
        "<span style=\"color:%5;\">%6</span>")
        .arg(tc.overlay, timestamp.toHtmlEscaped(), color, levelTag, tc.text, entry.message.toHtmlEscaped());

    m_textEdit->append(html);

    if (m_autoScroll) {
        auto *sb = m_textEdit->verticalScrollBar();
        sb->setValue(sb->maximum());
    }
}
