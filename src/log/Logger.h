#pragma once

#include <QObject>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QMutex>
#include <QTextStream>
#include "utils/Limits.h"

enum class LogLevel { Info, Warn, Error };

struct LogEntry {
    QDateTime timestamp;
    LogLevel  level;
    QString   message;
};

Q_DECLARE_METATYPE(LogEntry)

class Logger : public QObject {
    Q_OBJECT
public:
    static Logger &instance();

    void info(const QString &msg);
    void warn(const QString &msg);
    void error(const QString &msg);
    void flush();

    void setLogDir(const QString &dir);
    QString currentLogPath() const;

signals:
    void entryLogged(LogEntry entry);

private:
    Logger();
    ~Logger() override;

    void log(LogLevel level, const QString &msg);
    void writeToFile(const LogEntry &entry);
    void pruneOldLogs();
    void rotateIfNeeded();

    static constexpr int kMaxLogFiles = Limits::Log::kMaxLogFiles;
    static constexpr qint64 kMaxFileSize = Limits::Log::kMaxLogFileSize;

    mutable QMutex m_mutex;
    QFile       m_file;
    QTextStream m_stream;
    bool        m_fileOpen = false;
    QString     m_logsDir;
};
