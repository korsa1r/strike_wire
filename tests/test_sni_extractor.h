#pragma once
#include <QObject>

class TestSniExtractor : public QObject {
    Q_OBJECT
private slots:
    void validClientHello();
    void tooShort();
    void nonTlsData();
    void noSniExtension();
};
