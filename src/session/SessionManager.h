#pragma once

#include <QString>
#include <QList>
#include <QVector>
#include <QByteArray>
#include <vector>
#include <memory>
#include "model/Packet.h"
#include "rules/Rule.h"
#include "filter/SavedFilter.h"

struct EditorTabData {
    QString name;
    QByteArray textContent;
    bool dirty = false;
};

struct SessionData {
    int version = 1;
    QString timestamp;
    QString name;
    int packetCount = 0;
    int selectedPacketIndex = -1;
    int currentTab = 0;
    QList<int> tabOrder;
    QString captureMode;
    QString captureFilter;
    QString interceptFilter;
    QString logDir;
    QVector<Rule> rules;
    QVector<EditorTabData> editorTabs;
    QVector<SavedFilter> filters;
    std::vector<std::shared_ptr<Packet>> packets;
};

namespace SessionManager {

QString sessionsBaseDir();
QString saveSession(const SessionData &data, const QString &sessionsDir);
QString saveSessionTo(const SessionData &data, const QString &sessionPath);
bool loadSession(const QString &sessionDir, SessionData &out, QString &error);

QByteArray serializeRulesToJson(const QVector<Rule> &rules);
bool deserializeRulesFromJson(const QByteArray &json, QVector<Rule> &out, QString &error);

QByteArray serializeFiltersToJson(const QVector<SavedFilter> &filters);
bool deserializeFiltersFromJson(const QByteArray &json, QVector<SavedFilter> &out, QString &error);

}
