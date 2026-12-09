package com.cybershield.dashboard;

import com.cybershield.alert.AlertRepository;
import com.cybershield.alert.AlertStatus;
import com.cybershield.event.SecurityEventRepository;
import com.cybershield.event.Severity;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class DashboardService {

    private final SecurityEventRepository events;
    private final AlertRepository alerts;

    public DashboardService(SecurityEventRepository events, AlertRepository alerts) {
        this.events = events;
        this.alerts = alerts;
    }

    public SummaryDto summary() {
        Instant start = Instant.now().truncatedTo(ChronoUnit.HOURS).minus(23, ChronoUnit.HOURS);

        // Conta eventos por hora nas últimas 24 h; horas sem eventos ficam a zero
        Map<Instant, Long> counts = new HashMap<>();
        for (Instant at : events.findOccurredAtSince(start)) {
            counts.merge(at.truncatedTo(ChronoUnit.HOURS), 1L, Long::sum);
        }
        List<HourlyCount> hourly = new ArrayList<>();
        for (int i = 0; i < 24; i++) {
            Instant hour = start.plus(i, ChronoUnit.HOURS);
            hourly.add(new HourlyCount(hour, counts.getOrDefault(hour, 0L)));
        }

        return new SummaryDto(
                events.count(),
                alerts.countBySeverityAndStatus(Severity.CRITICAL, AlertStatus.OPEN),
                alerts.countBySeverityAndStatus(Severity.MEDIUM, AlertStatus.OPEN),
                alerts.countByStatus(AlertStatus.RESOLVED),
                hourly);
    }
}
