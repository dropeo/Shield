package com.cybershield.detection;

import com.cybershield.alert.Alert;
import com.cybershield.alert.AlertRepository;
import com.cybershield.alert.AlertStatus;
import com.cybershield.event.EventType;
import com.cybershield.event.SecurityEvent;
import com.cybershield.event.SecurityEventRepository;
import com.cybershield.event.Severity;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/** Motor de deteção por regras. Cada evento novo é avaliado e pode gerar alertas. */
@Service
public class DetectionService {

    public static final String RULE_BRUTE_FORCE = "BRUTE_FORCE";
    public static final String RULE_TRAFFIC_SPIKE = "TRAFFIC_SPIKE";
    public static final String RULE_SUSPICIOUS_ACCESS = "SUSPICIOUS_ACCESS";

    static final int BRUTE_FORCE_THRESHOLD = 5;
    static final Duration BRUTE_FORCE_WINDOW = Duration.ofSeconds(15);
    static final Duration ALERT_COOLDOWN = Duration.ofSeconds(60);
    static final double SPIKE_FACTOR = 10.0;
    static final int MIN_HISTORY = 3;

    private final SecurityEventRepository events;
    private final AlertRepository alerts;

    public DetectionService(SecurityEventRepository events, AlertRepository alerts) {
        this.events = events;
        this.alerts = alerts;
    }

    public List<Alert> evaluate(SecurityEvent event) {
        List<Alert> created = new ArrayList<>();
        switch (event.getType()) {
            case FAILED_LOGIN -> bruteForce(event).ifPresent(created::add);
            case TRAFFIC -> trafficSpike(event).ifPresent(created::add);
            case SUSPICIOUS_ACCESS -> created.add(alerts.save(new Alert(
                    Severity.MEDIUM, RULE_SUSPICIOUS_ACCESS, "Acesso suspeito",
                    event.getMessage(), event.getSourceIp())));
            case ADMIN_ACTIVITY -> { /* só registado, sem regra por agora */ }
        }
        return created;
    }

    /** Regra 1: 5 logins falhados do mesmo IP em 15 segundos => alerta CRÍTICO. */
    private Optional<Alert> bruteForce(SecurityEvent event) {
        Instant end = event.getOccurredAt();
        long failures = events.countByTypeAndSourceIpAndOccurredAtBetween(
                EventType.FAILED_LOGIN, event.getSourceIp(), end.minus(BRUTE_FORCE_WINDOW), end);
        if (failures < BRUTE_FORCE_THRESHOLD) {
            return Optional.empty();
        }
        // evita um alerta novo por cada tentativa extra do mesmo ataque
        boolean alreadyOpen = alerts.existsByRuleNameAndSourceIpAndStatusAndCreatedAtAfter(
                RULE_BRUTE_FORCE, event.getSourceIp(), AlertStatus.OPEN, Instant.now().minus(ALERT_COOLDOWN));
        if (alreadyOpen) {
            return Optional.empty();
        }
        return Optional.of(alerts.save(new Alert(
                Severity.CRITICAL, RULE_BRUTE_FORCE, "Possível ataque de força bruta",
                failures + " logins falhados em " + BRUTE_FORCE_WINDOW.toSeconds() + " segundos",
                event.getSourceIp())));
    }

    /** Regra 2: pedidos/min > 10x a mediana do histórico recente => alerta MÉDIO. */
    private Optional<Alert> trafficSpike(SecurityEvent event) {
        Integer current = event.getRequestsPerMinute();
        if (current == null || event.getId() == null) {
            return Optional.empty();
        }
        List<Integer> history = events.findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType.TRAFFIC, event.getId())
                .stream().map(SecurityEvent::getRequestsPerMinute).filter(v -> v != null).toList();
        if (history.size() < MIN_HISTORY) {
            return Optional.empty();
        }
        double baseline = Math.max(median(history), 1.0);
        if (current <= SPIKE_FACTOR * baseline) {
            return Optional.empty();
        }
        return Optional.of(alerts.save(new Alert(
                Severity.MEDIUM, RULE_TRAFFIC_SPIKE, "Tráfego anormal",
                current + " pedidos/min contra uma mediana histórica de " + Math.round(baseline),
                event.getSourceIp())));
    }

    static double median(List<Integer> values) {
        List<Integer> sorted = values.stream().sorted(Comparator.naturalOrder()).toList();
        int n = sorted.size();
        return n % 2 == 1 ? sorted.get(n / 2) : (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2.0;
    }
}
