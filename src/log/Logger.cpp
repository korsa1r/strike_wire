#include "Logger.h"

#include <QCoreApplication>
#include <QDir>

static const char *levelStr(LogLevel level) {
    switch (level) {
    case LogLevel::Info:  return "INFO";
    case LogLevel::Warn:  return "WARN";
    case LogLevel::Error: return "ERROR";
    }
    return "?";
}

Logger::Logger() {
    m_logsDir = QCoreApplication::applicationDirPath() + "/logs";
    QDir().mkpath(m_logsDir);

    pruneOldLogs();

    QString filename = QString("strike_wire_%1.log")
        .arg(QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss"));

    m_file.setFileName(m_logsDir + "/" + filename);
    if (m_file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        m_stream.setDevice(&m_file);
        m_fileOpen = true;
    }
}

Logger::~Logger() {
    flush();
}

Logger &Logger::instance() {
    static Logger s;
    return s;
}

void Logger::info(const QString &msg)  { log(LogLevel::Info, msg); }
void Logger::warn(const QString &msg)  { log(LogLevel::Warn, msg); }
void Logger::error(const QString &msg) { log(LogLevel::Error, msg); }

void Logger::log(LogLevel level, const QString &msg) {
    thread_local bool inLog = false;
    if (inLog) return;
    inLog = true;

    LogEntry entry;
    entry.timestamp = QDateTime::currentDateTime();
    entry.level     = level;
    entry.message   = msg;

    writeToFile(entry);
    emit entryLogged(entry);

    inLog = false;
}

void Logger::writeToFile(const LogEntry &entry) {
    QMutexLocker lock(&m_mutex);
    if (!m_fileOpen) return;

    m_stream << entry.timestamp.toString("yyyy-MM-dd HH:mm:ss.zzz")
             << " [" << levelStr(entry.level) << "] "
             << entry.message << "\n";

    if (entry.level == LogLevel::Error)
        m_stream.flush();

    rotateIfNeeded();
}

void Logger::flush() {
    QMutexLocker lock(&m_mutex);
    if (m_fileOpen)
        m_stream.flush();
}

void Logger::setLogDir(const QString &dir) {
    QMutexLocker lock(&m_mutex);
    if (m_fileOpen) {
        m_stream.flush();
        m_file.close();
        m_fileOpen = false;
    }

    m_logsDir = dir;
    QDir().mkpath(m_logsDir);

    QString filename = QString("strike_wire_%1.log")
        .arg(QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss"));
    m_file.setFileName(m_logsDir + "/" + filename);
    if (m_file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        m_stream.setDevice(&m_file);
        m_fileOpen = true;
    }
}

QString Logger::currentLogPath() const {
    QMutexLocker lock(&m_mutex);
    return m_file.fileName();
}

void Logger::pruneOldLogs() {
    QDir dir(m_logsDir);
    QStringList filters = {QStringLiteral("strike_wire_*.log")};
    QFileInfoList files = dir.entryInfoList(filters, QDir::Files, QDir::Time);

    while (files.size() > kMaxLogFiles) {
        QFile::remove(files.last().absoluteFilePath());
        files.removeLast();
    }
}

void Logger::rotateIfNeeded() {
    if (m_file.size() < kMaxFileSize) return;

    m_stream.flush();
    m_file.close();

    pruneOldLogs();

    QString filename = QString("strike_wire_%1.log")
        .arg(QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss"));
    m_file.setFileName(m_logsDir + "/" + filename);
    if (m_file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        m_stream.setDevice(&m_file);
    } else {
        m_fileOpen = false;
    }
}
