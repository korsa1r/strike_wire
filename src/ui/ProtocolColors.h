#pragma once

#include <QColor>
#include <QString>
#include "settings/AppSettings.h"

inline QColor protocolColor(const QString &name) {
    auto tc = AppSettings::currentColors();
    if (name == "IPv4" || name == "IPv6")
        return QColor(tc.mauve);
    if (name == "TCP")
        return QColor(tc.accent);
    if (name == "UDP")
        return QColor(tc.peach);
    if (name == "HTTP" || name == "HTTP/2" || name == "HTTPS")
        return QColor(tc.green);
    if (name == "TLS")
        return QColor(tc.yellow);
    if (name == "DNS")
        return QColor(tc.yellow);
    if (name == "ICMP" || name == "ICMPv6")
        return QColor(tc.red);
    if (name == "DHCP")
        return QColor(tc.peach);
    if (name == "FTP")
        return QColor(tc.teal);
    if (name == "SMTP")
        return QColor(tc.teal);
    if (name == "WebSocket")
        return QColor(tc.green);
    if (name == "SSH")
        return QColor(tc.lavender);
    if (name == "SMB2" || name == "SMB1")
        return QColor(tc.flamingo);
    return QColor(tc.text);
}

inline QColor tintBase(const QColor &base, int rShift, int gShift, int bShift) {
    return QColor(qBound(0, base.red() + rShift, 255),
                  qBound(0, base.green() + gShift, 255),
                  qBound(0, base.blue() + bShift, 255));
}

inline QColor protocolRowBackground(const QString &name) {
    QColor base(AppSettings::currentColors().base);
    if (name == "IPv4" || name == "IPv6")
        return tintBase(base, 12, 5, 25);
    if (name == "TCP")
        return tintBase(base, 0, 20, 5);
    if (name == "UDP")
        return tintBase(base, 0, 5, 25);
    if (name == "HTTP" || name == "HTTP/2" || name == "HTTPS")
        return tintBase(base, 0, 20, 20);
    if (name == "TLS")
        return tintBase(base, 12, 5, 25);
    if (name == "DNS")
        return tintBase(base, 12, 5, 25);
    if (name == "ICMP" || name == "ICMPv6")
        return tintBase(base, 25, 20, 0);
    if (name == "DHCP")
        return tintBase(base, 20, 10, 0);
    if (name == "FTP" || name == "SMTP")
        return tintBase(base, 0, 15, 15);
    if (name == "WebSocket")
        return tintBase(base, 0, 20, 20);
    if (name == "SSH")
        return tintBase(base, 10, 10, 25);
    if (name == "SMB2" || name == "SMB1")
        return tintBase(base, 20, 12, 8);
    return base;
}
