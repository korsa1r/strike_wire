#pragma once

#include <QWidget>
#include <QTextEdit>
#include <QLabel>
#include <QVector>

#include "log/Logger.h"
#include "utils/Limits.h"

class ConsolePanel : public QWidget {
    Q_OBJECT
public:
    explicit ConsolePanel(QWidget *parent = nullptr);

    bool autoScroll() const { return m_autoScroll; }

public slots:
    void onEntryLogged(LogEntry entry);
    void setFilterLevel(int index);
    void setAutoScroll(bool on);
    void clear();

private:
    void appendEntryToDisplay(const LogEntry &entry);
    bool passesFilter(LogLevel level) const;

    QTextEdit    *m_textEdit = nullptr;
    QLabel       *m_droppedLabel = nullptr;

    QVector<LogEntry> m_entries;
    int m_filterLevel = 0;
    bool m_autoScroll = true;
    int m_droppedCount = 0;

    static constexpr int kMaxEntries = Limits::Log::kMaxConsoleEntries;
};
