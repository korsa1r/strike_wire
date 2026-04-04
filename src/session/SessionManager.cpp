#include "SessionManager.h"
#include "pcap/PcapFile.h"
#include "parsers/ParserChain.h"
#include "log/Logger.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QSet>
#include <QStandardPaths>
#include <QDateTime>

static QString actionTypeToString(RuleActionType t) {
    switch (t) {
    case RuleActionType::Modify: return QStringLiteral("Modify");
    case RuleActionType::Drop:   return QStringLiteral("Drop");
    case RuleActionType::Log:    return QStringLiteral("Log");
    }
    return QStringLiteral("Log");
}

static RuleActionType actionTypeFromString(const QString &s) {
    if (s == QStringLiteral("Modify")) return RuleActionType::Modify;
    if (s == QStringLiteral("Drop"))   return RuleActionType::Drop;
    return RuleActionType::Log;
}

static QJsonArray rulesToJsonArray(const QVector<Rule> &rules) {
    QJsonArray arr;
    for (const auto &r : rules) {
        QJsonObject obj;
        obj[QStringLiteral("enabled")]     = r.enabled;
        obj[QStringLiteral("filter")]      = r.filterExpression;
        obj[QStringLiteral("actionType")]  = actionTypeToString(r.action.type);
        obj[QStringLiteral("targetLayer")] = r.action.targetLayer;
        obj[QStringLiteral("targetField")] = r.action.targetField;
        obj[QStringLiteral("newValue")]    = r.action.newValue;
        arr.append(obj);
    }
    return arr;
}

static QString filterTypeToString(FilterType t) {
    return t == FilterType::Capture ? QStringLiteral("Capture") : QStringLiteral("Intercept");
}

static FilterType filterTypeFromString(const QString &s) {
    return s == QStringLiteral("Intercept") ? FilterType::Intercept : FilterType::Capture;
}

static QJsonArray filtersToJsonArray(const QVector<SavedFilter> &filters) {
    QJsonArray arr;
    for (const auto &f : filters) {
        QJsonObject obj;
        obj[QStringLiteral("name")]       = f.name;
        obj[QStringLiteral("expression")] = f.expression;
        obj[QStringLiteral("type")]       = filterTypeToString(f.type);
        obj[QStringLiteral("active")]     = f.active;
        arr.append(obj);
    }
    return arr;
}

static QVector<SavedFilter> filtersFromJsonArray(const QJsonArray &arr) {
    QVector<SavedFilter> filters;
    for (const auto &val : arr) {
        QJsonObject obj = val.toObject();
        SavedFilter f;
        f.name       = obj[QStringLiteral("name")].toString();
        f.expression = obj[QStringLiteral("expression")].toString();
        f.type       = filterTypeFromString(obj[QStringLiteral("type")].toString());
        f.active     = obj[QStringLiteral("active")].toBool();
        filters.append(std::move(f));
    }
    return filters;
}

static QVector<Rule> rulesFromJsonArray(const QJsonArray &arr) {
    QVector<Rule> rules;
    for (const auto &val : arr) {
        QJsonObject obj = val.toObject();
        Rule r;
        r.enabled          = obj[QStringLiteral("enabled")].toBool(true);
        r.filterExpression = obj[QStringLiteral("filter")].toString();
        r.action.type        = actionTypeFromString(obj[QStringLiteral("actionType")].toString());
        r.action.targetLayer = obj[QStringLiteral("targetLayer")].toString();
        r.action.targetField = obj[QStringLiteral("targetField")].toString();
        r.action.newValue    = obj[QStringLiteral("newValue")].toString();
        if (!r.filterExpression.isEmpty())
            r.compiledFilter.compile(r.filterExpression);
        rules.append(std::move(r));
    }
    return rules;
}

QString SessionManager::sessionsBaseDir() {
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/sessions";
}

static QString writeSessionToPath(const SessionData &data, const QString &sessionPath) {
    QDir().mkpath(sessionPath);

    QString logsPath = sessionPath + "/logs";
    QDir().mkpath(logsPath);

    auto packetsToSave = data.packets;

    QString pcapPath = sessionPath + "/packets.pcap";
    QString pcapError;
    if (!packetsToSave.empty()) {
        if (!PcapFile::writeClassicPcap(pcapPath, packetsToSave, pcapError))
            return {};
    }

    QJsonObject root;
    root[QStringLiteral("version")]              = data.version;
    root[QStringLiteral("timestamp")]            = data.timestamp;
    root[QStringLiteral("name")]                 = QDir(sessionPath).dirName();
    root[QStringLiteral("packetCount")]          = data.packetCount;
    root[QStringLiteral("selectedPacketIndex")]  = data.selectedPacketIndex;
    root[QStringLiteral("currentTab")]           = data.currentTab;
    root[QStringLiteral("captureMode")]          = data.captureMode;
    root[QStringLiteral("captureFilter")]        = data.captureFilter;
    root[QStringLiteral("interceptFilter")]      = data.interceptFilter;
    root[QStringLiteral("logDir")]               = logsPath;

    QJsonArray tabOrderArr;
    for (int v : data.tabOrder) tabOrderArr.append(v);
    root[QStringLiteral("tabOrder")] = tabOrderArr;

    root[QStringLiteral("rules")] = rulesToJsonArray(data.rules);
    root[QStringLiteral("filters")] = filtersToJsonArray(data.filters);

    QJsonArray editorArr;
    for (const auto &tab : data.editorTabs) {
        QJsonObject obj;
        obj[QStringLiteral("name")]  = tab.name;
        obj[QStringLiteral("data")]  = QString::fromLatin1(tab.textContent.toBase64());
        obj[QStringLiteral("dirty")] = tab.dirty;
        editorArr.append(obj);
    }
    root[QStringLiteral("editorTabs")] = editorArr;

    QFile jsonFile(sessionPath + "/session.json");
    if (!jsonFile.open(QIODevice::WriteOnly | QIODevice::Text))
        return {};

    jsonFile.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    jsonFile.close();

    return sessionPath;
}

QString SessionManager::saveSession(const SessionData &data, const QString &sessionsDir) {
    QString folderName = QDateTime::currentDateTime().toString("yyyy-MM-dd_HH-mm-ss");
    return writeSessionToPath(data, sessionsDir + "/" + folderName);
}

QString SessionManager::saveSessionTo(const SessionData &data, const QString &sessionPath) {
    return writeSessionToPath(data, sessionPath);
}

bool SessionManager::loadSession(const QString &sessionDir, SessionData &out, QString &error) {
    QFile jsonFile(sessionDir + "/session.json");
    if (!jsonFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        error = "Cannot open session.json";
        return false;
    }

    QJsonParseError parseErr;
    QJsonDocument doc = QJsonDocument::fromJson(jsonFile.readAll(), &parseErr);
    jsonFile.close();

    if (doc.isNull()) {
        error = "Invalid JSON: " + parseErr.errorString();
        return false;
    }

    QJsonObject root = doc.object();
    out.version             = root[QStringLiteral("version")].toInt(1);
    if (out.version != 1) {
        error = QString("Unsupported session version: %1").arg(out.version);
        return false;
    }
    out.timestamp           = root[QStringLiteral("timestamp")].toString();
    out.name                = root[QStringLiteral("name")].toString();
    out.packetCount         = qMax(0, root[QStringLiteral("packetCount")].toInt());
    out.selectedPacketIndex = qMax(-1, root[QStringLiteral("selectedPacketIndex")].toInt(-1));
    out.currentTab          = qBound(0, root[QStringLiteral("currentTab")].toInt(), 5);
    out.captureMode         = root[QStringLiteral("captureMode")].toString("sniff");
    if (out.captureMode != QStringLiteral("sniff") && out.captureMode != QStringLiteral("intercept"))
        out.captureMode = QStringLiteral("sniff");
    out.captureFilter       = root[QStringLiteral("captureFilter")].toString();
    out.interceptFilter     = root[QStringLiteral("interceptFilter")].toString();
    out.logDir              = root[QStringLiteral("logDir")].toString();

    out.tabOrder.clear();
    QJsonArray tabOrderArr = root[QStringLiteral("tabOrder")].toArray();
    {
        QSet<int> seen;
        for (const auto &v : tabOrderArr) {
            int idx = v.toInt(-1);
            if (idx >= 0 && idx < 6 && !seen.contains(idx)) {
                out.tabOrder.append(idx);
                seen.insert(idx);
            }
        }
        if (out.tabOrder.size() != 6)
            out.tabOrder = {0, 1, 2, 3, 4, 5};
    }

    out.rules = rulesFromJsonArray(root[QStringLiteral("rules")].toArray());
    out.filters = filtersFromJsonArray(root[QStringLiteral("filters")].toArray());

    out.editorTabs.clear();
    QJsonArray editorArr = root[QStringLiteral("editorTabs")].toArray();
    for (const auto &val : editorArr) {
        QJsonObject obj = val.toObject();
        EditorTabData tab;
        tab.name        = obj[QStringLiteral("name")].toString();
        tab.textContent = QByteArray::fromBase64(obj[QStringLiteral("data")].toString().toLatin1());
        tab.dirty       = obj[QStringLiteral("dirty")].toBool();
        out.editorTabs.append(std::move(tab));
    }

    QString pcapPath = sessionDir + "/packets.pcap";
    if (QFile::exists(pcapPath)) {
        QString pcapError;
        if (!PcapFile::readFile(pcapPath, out.packets, pcapError)) {
            error = "Failed to read packets: " + pcapError;
            return false;
        }

        ParserChain parser;
        for (auto &pkt : out.packets)
            parser.parse(*pkt);
    }

    return true;
}

QByteArray SessionManager::serializeRulesToJson(const QVector<Rule> &rules) {
    QJsonObject root;
    root[QStringLiteral("version")] = 1;
    root[QStringLiteral("rules")]   = rulesToJsonArray(rules);
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

bool SessionManager::deserializeRulesFromJson(const QByteArray &json, QVector<Rule> &out, QString &error) {
    QJsonParseError parseErr;
    QJsonDocument doc = QJsonDocument::fromJson(json, &parseErr);
    if (doc.isNull()) {
        error = "Invalid JSON: " + parseErr.errorString();
        return false;
    }

    QJsonObject root = doc.object();
    out = rulesFromJsonArray(root[QStringLiteral("rules")].toArray());
    return true;
}

QByteArray SessionManager::serializeFiltersToJson(const QVector<SavedFilter> &filters) {
    QJsonObject root;
    root[QStringLiteral("version")] = 1;
    root[QStringLiteral("filters")] = filtersToJsonArray(filters);
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

bool SessionManager::deserializeFiltersFromJson(const QByteArray &json, QVector<SavedFilter> &out, QString &error) {
    QJsonParseError parseErr;
    QJsonDocument doc = QJsonDocument::fromJson(json, &parseErr);
    if (doc.isNull()) {
        error = "Invalid JSON: " + parseErr.errorString();
        return false;
    }

    QJsonObject root = doc.object();
    out = filtersFromJsonArray(root[QStringLiteral("filters")].toArray());
    return true;
}
