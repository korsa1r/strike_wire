#pragma once

#include <QString>
#include <QByteArray>
#include <QMap>
#include <QList>
#include "model/Packet.h"

namespace PacketFormat {

struct BuildResult {
    QByteArray rawData;
    bool outbound = true;
    bool valid = false;
    QString error;
};

QString serialize(const Packet &packet);

QString newTemplate(const QString &networkLayer = "IPv4",
                    const QString &transportLayer = "TCP");

BuildResult build(const QString &text);

bool saveToFile(const QString &path, const QString &text);
QString loadFromFile(const QString &path);

}
