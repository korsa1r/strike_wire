#include "test_rules_engine.h"
#include <QtTest>
#include "rules/RulesEngine.h"
#include "rules/Rule.h"
#include "filter/CaptureFilter.h"
#include "parsers/ParserChain.h"
#include "model/Packet.h"
#include "test_helpers.h"

static Packet makeTcpPkt()
{
    Packet pkt;
    pkt.protocol = "TCP";
    pkt.protocolFlags = Packet::kProtoIPv4 | Packet::kProtoTCP;
    pkt.srcIp = "192.168.1.1";
    pkt.dstIp = "10.0.0.1";
    pkt.srcPort = 1234;
    pkt.dstPort = 80;
    pkt.rawData = QByteArray(40, '\0');
    return pkt;
}

void TestRulesEngine::noRulesPass()
{
    RulesEngine engine;
    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);
}

void TestRulesEngine::dropRuleMatches()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    rule.compiledFilter.compile("tcp");
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Drop);
}

void TestRulesEngine::disabledRuleSkipped()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = false;
    rule.filterExpression = "tcp";
    rule.compiledFilter.compile("tcp");
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);
}

void TestRulesEngine::logRuleIncrementsHitCount()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    rule.compiledFilter.compile("tcp");
    rule.action.type = RuleActionType::Log;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    engine.evaluate(pkt, raw, pkt.rawData.size());
    engine.evaluate(pkt, raw, pkt.rawData.size());
    engine.evaluate(pkt, raw, pkt.rawData.size());

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts.size(), 1);
    QCOMPARE(counts[0], 3);
}

void TestRulesEngine::hasActiveRulesFlag()
{
    RulesEngine engine;
    QVERIFY(!engine.hasActiveRules());

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "";
    rule.action.type = RuleActionType::Log;
    engine.setRules({rule});
    QVERIFY(engine.hasActiveRules());

    Rule disabled;
    disabled.enabled = false;
    disabled.filterExpression = "";
    disabled.action.type = RuleActionType::Log;
    engine.setRules({disabled});
    QVERIFY(!engine.hasActiveRules());
}

void TestRulesEngine::hitCountsVector()
{
    RulesEngine engine;

    Rule r1;
    r1.enabled = true;
    r1.filterExpression = "tcp";
    r1.compiledFilter.compile("tcp");
    r1.action.type = RuleActionType::Log;

    Rule r2;
    r2.enabled = true;
    r2.filterExpression = "udp";
    r2.compiledFilter.compile("udp");
    r2.action.type = RuleActionType::Log;

    engine.setRules({r1, r2});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    engine.evaluate(pkt, raw, pkt.rawData.size());

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts.size(), 2);
    QCOMPARE(counts[0], 1);
    QCOMPARE(counts[1], 0);
}

void TestRulesEngine::nonMatchingRuleSkipped()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "udp";
    rule.compiledFilter.compile("udp");
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);
}

void TestRulesEngine::invalidFilterSkipped()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "blah blah garbage";
    rule.compiledFilter.compile(rule.filterExpression);
    rule.action.type = RuleActionType::Drop;

    QVERIFY(!rule.compiledFilter.isValid());

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts[0], 0);
}

void TestRulesEngine::orFilterMatches()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "ip.src == 192.168.1.1 or ip.dst == 192.168.1.1";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Drop);
}

void TestRulesEngine::orFilterNoMatch()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "ip.src == 99.99.99.99 or ip.dst == 99.99.99.99";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);
}

void TestRulesEngine::andFilterMatches()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp and ip.src == 192.168.1.1";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Drop);
}

void TestRulesEngine::andFilterNoMatch()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "udp and ip.src == 192.168.1.1";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());

    RuleVerdict v = engine.evaluate(pkt, raw, pkt.rawData.size());
    QCOMPARE(v, RuleVerdict::Pass);
}

void TestRulesEngine::ipFieldFilter()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "ip.dst == 10.0.0.1";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Log;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    engine.evaluate(pkt, raw, pkt.rawData.size());

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts[0], 1);

    Packet pkt2 = makeTcpPkt();
    pkt2.dstIp = "99.99.99.99";
    auto *raw2 = reinterpret_cast<uint8_t *>(pkt2.rawData.data());
    engine.evaluate(pkt2, raw2, pkt2.rawData.size());

    counts = engine.hitCounts();
    QCOMPARE(counts[0], 1);
}

void TestRulesEngine::flagBasedProtocolMatch()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Log;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    pkt.protocol = "HTTP";
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    engine.evaluate(pkt, raw, pkt.rawData.size());

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts[0], 1);
}

void TestRulesEngine::emptyFilterMatchesAll()
{
    RulesEngine engine;

    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    QVERIFY(rule.compiledFilter.isValid());
    rule.action.type = RuleActionType::Log;

    engine.setRules({rule});

    Packet pkt = makeTcpPkt();
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    engine.evaluate(pkt, raw, pkt.rawData.size());

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts[0], 1);
}

void TestRulesEngine::compileErrorSetsInvalid()
{
    CaptureFilter cf;

    QVERIFY(!cf.isValid());

    QVERIFY(cf.compile("tcp"));
    QVERIFY(cf.isValid());

    QVERIFY(!cf.compile("blah blah"));
    QVERIFY(!cf.isValid());

    QVERIFY(cf.compile("ip.src == 1.2.3.4 or ip.dst == 1.2.3.4"));
    QVERIFY(cf.isValid());

    QVERIFY(!cf.compile("ip.src =="));
    QVERIFY(!cf.isValid());
}

void TestRulesEngine::modifyIpv4Ttl()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,  1234, 80);
    chain.parse(pkt);

    QVERIFY(pkt.layers.size() >= 2);
    QCOMPARE(pkt.layers[0]->name(), QString("IPv4"));

    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    size_t rawLen = static_cast<size_t>(pkt.rawData.size());

    uint8_t originalTtl = raw[8];
    QCOMPARE(originalTtl, static_cast<uint8_t>(64));

    RulesEngine engine;
    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Modify;
    rule.action.targetLayer = "IPv4";
    rule.action.targetField = "TTL";
    rule.action.newValue = "128";

    engine.setRules({rule});
    RuleVerdict v = engine.evaluate(pkt, raw, rawLen);

    QCOMPARE(v, RuleVerdict::Pass);
    QCOMPARE(raw[8], static_cast<uint8_t>(128));

    QVector<int> counts = engine.hitCounts();
    QCOMPARE(counts[0], 1);
}

void TestRulesEngine::modifyTcpDstPort()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,  1234, 80);
    chain.parse(pkt);

    QVERIFY(pkt.layers.size() >= 2);
    QCOMPARE(pkt.layers[1]->name(), QString("TCP"));

    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    size_t rawLen = static_cast<size_t>(pkt.rawData.size());

    uint16_t originalDstPort = (static_cast<uint16_t>(raw[22]) << 8) | raw[23];
    QCOMPARE(originalDstPort, static_cast<uint16_t>(80));

    RulesEngine engine;
    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Modify;
    rule.action.targetLayer = "TCP";
    rule.action.targetField = "Destination Port";
    rule.action.newValue = "8080";

    engine.setRules({rule});
    RuleVerdict v = engine.evaluate(pkt, raw, rawLen);

    QCOMPARE(v, RuleVerdict::Pass);
    uint16_t newDstPort = (static_cast<uint16_t>(raw[22]) << 8) | raw[23];
    QCOMPARE(newDstPort, static_cast<uint16_t>(8080));
}

void TestRulesEngine::modifyWrongFieldNoChange()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,  1234, 80);
    chain.parse(pkt);

    QByteArray originalData = pkt.rawData;
    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    size_t rawLen = static_cast<size_t>(pkt.rawData.size());

    RulesEngine engine;
    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "tcp";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Modify;
    rule.action.targetLayer = "IPv4";
    rule.action.targetField = "NonExistentField";
    rule.action.newValue = "999";

    engine.setRules({rule});
    engine.evaluate(pkt, raw, rawLen);

    QCOMPARE(pkt.rawData, originalData);
}

void TestRulesEngine::dropWithParsedPacket()
{
    ParserChain chain;
    Packet pkt;
    pkt.rawData = TestHelpers::makeIpv4TcpPacket(
        192, 168, 1, 1,  10, 0, 0, 1,  1234, 80);
    chain.parse(pkt);

    auto *raw = reinterpret_cast<uint8_t *>(pkt.rawData.data());
    size_t rawLen = static_cast<size_t>(pkt.rawData.size());

    RulesEngine engine;
    Rule rule;
    rule.enabled = true;
    rule.filterExpression = "ip.dst == 10.0.0.1";
    QVERIFY(rule.compiledFilter.compile(rule.filterExpression));
    rule.action.type = RuleActionType::Drop;

    engine.setRules({rule});
    RuleVerdict v = engine.evaluate(pkt, raw, rawLen);

    QCOMPARE(v, RuleVerdict::Drop);
}
