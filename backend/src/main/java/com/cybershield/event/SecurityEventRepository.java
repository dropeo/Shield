package com.cybershield.event;

import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {

    List<SecurityEvent> findTop100ByOrderByOccurredAtDesc();

    long countByTypeAndSourceIpAndOccurredAtBetween(EventType type, String sourceIp, Instant from, Instant to);

    List<SecurityEvent> findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType type, Long id);

    long countByTypeAndOccurredAtAfter(EventType type, Instant after);

    List<SecurityEvent> findByOccurredAtGreaterThanEqual(Instant from);
}
