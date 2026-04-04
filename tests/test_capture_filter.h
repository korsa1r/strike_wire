#pragma once
#include <QObject>

class TestCaptureFilter : public QObject {
    Q_OBJECT
private slots:
    void compileValidProtocol();
    void compileInvalidExpression();
    void matchProtocolFlag();
    void noMatchWrongProtocol();
    void matchIpSrc();
    void matchPortField();
    void matchOrExpression();
    void matchAndExpression();
    void matchNotExpression();
    void emptyMatchesAll();
    void compileErrorSetsErrorString();
    void deeplyNestedExpression();
    void allPortOperators();
    void processContainsFilter();
};
