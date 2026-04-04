#pragma once

#include <QString>
#include <atomic>
#include "filter/CaptureFilter.h"

enum class RuleActionType {
    Modify,
    Drop,
    Log
};

struct RuleAction {
    RuleActionType type = RuleActionType::Log;
    QString targetLayer;
    QString targetField;
    QString newValue;
};

struct Rule {
    bool enabled = true;
    QString filterExpression;
    CaptureFilter compiledFilter;
    RuleAction action;
    std::atomic<int> hitCount{0};

    Rule() = default;
    Rule(const Rule &other)
        : enabled(other.enabled)
        , filterExpression(other.filterExpression)
        , compiledFilter()
        , action(other.action)
        , hitCount(other.hitCount.load(std::memory_order_relaxed)) {
        compiledFilter.compile(filterExpression);
    }
    Rule(Rule &&other) noexcept
        : enabled(other.enabled)
        , filterExpression(std::move(other.filterExpression))
        , compiledFilter(std::move(other.compiledFilter))
        , action(std::move(other.action))
        , hitCount(other.hitCount.load(std::memory_order_relaxed)) {}
    Rule &operator=(const Rule &other) {
        if (this != &other) {
            enabled = other.enabled;
            filterExpression = other.filterExpression;
            compiledFilter.compile(filterExpression);
            action = other.action;
            hitCount.store(other.hitCount.load(std::memory_order_relaxed), std::memory_order_relaxed);
        }
        return *this;
    }
    Rule &operator=(Rule &&other) noexcept {
        if (this != &other) {
            enabled = other.enabled;
            filterExpression = std::move(other.filterExpression);
            compiledFilter = std::move(other.compiledFilter);
            action = std::move(other.action);
            hitCount.store(other.hitCount.load(std::memory_order_relaxed), std::memory_order_relaxed);
        }
        return *this;
    }
};
