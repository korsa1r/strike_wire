#pragma once
#include <QObject>

class TestRulesEngine : public QObject {
    Q_OBJECT
private slots:
    void noRulesPass();
    void dropRuleMatches();
    void disabledRuleSkipped();
    void logRuleIncrementsHitCount();
    void hasActiveRulesFlag();
    void hitCountsVector();
    void nonMatchingRuleSkipped();

    void invalidFilterSkipped();
    void orFilterMatches();
    void orFilterNoMatch();
    void andFilterMatches();
    void andFilterNoMatch();
    void ipFieldFilter();
    void flagBasedProtocolMatch();
    void emptyFilterMatchesAll();
    void compileErrorSetsInvalid();

    void modifyIpv4Ttl();
    void modifyTcpDstPort();
    void modifyWrongFieldNoChange();
    void dropWithParsedPacket();
};
