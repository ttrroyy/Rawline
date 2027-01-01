#pragma once

#include "include/database/entities/Profile.h"

// The profile table's latency bands.
enum class LatencyGrade { None, Good, Fair, Slow, Failed, ConnectOnly };

inline LatencyGrade latencyGradeOf(int latencyMs) {
    if (latencyMs == Configs::kLatencyConnectOnly) return LatencyGrade::ConnectOnly;
    if (latencyMs < 0) return LatencyGrade::Failed;
    if (latencyMs == 0) return LatencyGrade::None;
    if (latencyMs <= 100) return LatencyGrade::Good;
    if (latencyMs <= 300) return LatencyGrade::Fair;
    return LatencyGrade::Slow;
}
