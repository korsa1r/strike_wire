#include "RulesEngine.h"
#include "log/Logger.h"
#include <cstring>

RuleVerdict RulesEngine::evaluate(Packet &packet, uint8_t *rawData, size_t rawLen) {
    QReadLocker lock(&m_lock);

    RuleVerdict verdict = RuleVerdict::Pass;

    for (auto &rule : m_rules) {
        if (!rule.enabled) continue;
        if (!rule.compiledFilter.isValid()) continue;
        if (rule.compiledFilter.isEmpty() || rule.compiledFilter.matches(packet)) {
            rule.hitCount.fetch_add(1, std::memory_order_relaxed);

            switch (rule.action.type) {
            case RuleActionType::Drop:
                verdict = RuleVerdict::Drop;
                break;
            case RuleActionType::Modify: {
                for (auto &layer : packet.layers) {
                    if (layer->name() == rule.action.targetLayer) {
                        auto fieldList = layer->fields();
                        for (int fi = 0; fi < fieldList.size(); ++fi) {
                            if (fieldList[fi].name == rule.action.targetField &&
                                fieldList[fi].editable) {
                                layer->applyEdit(fi, rule.action.newValue, rawData, rawLen);
                                break;
                            }
                        }
                        break;
                    }
                }
                break;
            }
            case RuleActionType::Log:
                Logger::instance().info(
                    QString("[Rule] %1:%2 -> %3:%4 %5 len=%6")
                        .arg(packet.srcIp).arg(packet.srcPort)
                        .arg(packet.dstIp).arg(packet.dstPort)
                        .arg(packet.protocol)
                        .arg(packet.rawData.size()));
                break;
            }
        }
        if (verdict == RuleVerdict::Drop) break;
    }

    return verdict;
}

void RulesEngine::setRules(const QVector<Rule> &rules) {
    QWriteLocker lock(&m_lock);
    m_rules = rules;

    bool active = false;
    for (const auto &rule : m_rules) {
        if (rule.enabled) { active = true; break; }
    }
    m_hasActive.store(active, std::memory_order_release);
}

QVector<int> RulesEngine::hitCounts() const {
    QReadLocker lock(&m_lock);
    QVector<int> counts;
    counts.reserve(m_rules.size());
    for (const auto &rule : m_rules) {
        counts.append(rule.hitCount.load(std::memory_order_relaxed));
    }
    return counts;
}
