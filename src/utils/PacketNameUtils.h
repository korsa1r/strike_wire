#pragma once

#include <QString>
#include <QRegularExpression>

namespace PacketNameUtils {

inline QString sanitize(const QString &input) {
    QString name = input;

    if (name.endsWith(".packet", Qt::CaseInsensitive))
        name.chop(7);

    static const QRegularExpression kIllegal(R"([\\/:*?"<>|])");
    name.remove(kIllegal);

    name = name.trimmed();

    if (name.size() > 50)
        name = name.left(50);

    if (name.isEmpty())
        name = QStringLiteral("untitled");

    return name;
}

inline QString withExtension(const QString &input) {
    return sanitize(input) + QStringLiteral(".packet");
}

inline QString displayName(const QString &fullName) {
    QString name = fullName;

    if (name.startsWith("* "))
        name = name.mid(2);

    if (name.endsWith(".packet", Qt::CaseInsensitive))
        name.chop(7);

    if (name.isEmpty())
        name = QStringLiteral("untitled");

    return name;
}

}
