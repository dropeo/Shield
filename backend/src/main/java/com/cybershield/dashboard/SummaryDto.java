package com.cybershield.dashboard;

import java.util.List;

public record SummaryDto(long totalEvents, long openCriticalAlerts, long openMediumAlerts,
                         long resolvedIncidents, List<HourlyCount> hourly) {}
