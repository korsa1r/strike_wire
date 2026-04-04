#pragma once
#include <QObject>

class TestHttpParser : public QObject {
    Q_OBJECT
private slots:
    void parseGetRequest();
    void parsePostWithContentLength();
    void parseHttpResponse();
    void parseChunkedResponse();
    void parseAllMethods();
    void rejectBinaryGarbage();
    void rejectTruncatedHeaders();
    void longRequestLine();
    void manyHeaders();
    void headerContinuationLine();
    void contentLengthOverflow();
    void emptyBody();
    void httpVersionExtraction();
    void responseNoBody();
};
