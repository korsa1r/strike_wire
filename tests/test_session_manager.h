#pragma once
#include <QObject>

class TestSessionManager : public QObject {
    Q_OBJECT
private slots:
    void roundTrip();
    void loadCorruptJson();
    void loadMissingSessionJson();
    void loadOutOfRangeValues();
    void loadUnsupportedVersion();
};
