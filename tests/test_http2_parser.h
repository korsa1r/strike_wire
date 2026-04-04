#pragma once
#include <QObject>

class TestHttp2Parser : public QObject {
    Q_OBJECT
private slots:
    void parseConnectionPreface();
    void parseSettingsFrame();
    void parseDataFrame();
    void parsePingFrame();
    void rejectInvalidFrameType();
    void rejectOversizedFrame();
    void parseMultipleFrames();
    void looksLikeHttp2Detection();
};
