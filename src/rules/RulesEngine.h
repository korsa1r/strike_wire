#pragma once

#include <QReadWriteLock>
#include <QVector>
#include <atomic>
#include "Rule.h"
#include "model/Packet.h"

enum class RuleVerdict {
    Pass,
    Drop
};

class RulesEngine {
public:
    RulesEngine() = default;

    RuleVerdict evaluate(Packet &packet, uint8_t *rawData, size_t rawLen);

    void setRules(const QVector<Rule> &rules);

    bool hasActiveRules() const { return m_hasActive.load(std::memory_order_acquire); }

    QVector<int> hitCounts() const;

private:
    mutable QReadWriteLock m_lock;
    QVector<Rule> m_rules;
    std::atomic<bool> m_hasActive{false};
};
