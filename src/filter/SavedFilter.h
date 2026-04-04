#pragma once

#include <QString>

enum class FilterType { Capture, Intercept };

struct SavedFilter {
    QString name;
    QString expression;
    FilterType type = FilterType::Capture;
    bool active = false;
};
