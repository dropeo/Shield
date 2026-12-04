package com.cybershield.alert;

import com.cybershield.event.Severity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;

public interface AlertRepository extends JpaRepository<Alert, Long> {

    List<Alert> findTop100ByOrderByCreatedAtDesc();

    boolean existsByRuleNameAndSourceIpAndStatusAndCreatedAtAfter(
            String ruleName, String sourceIp, AlertStatus status, Instant after);

    long countBySeverityAndStatus(Severity severity, AlertStatus status);

    long countByStatus(AlertStatus status);
}
