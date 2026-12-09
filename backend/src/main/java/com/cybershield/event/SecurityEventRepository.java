package com.cybershield.event;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.List;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {

    List<SecurityEvent> findTop100ByOrderByOccurredAtDesc();

    long countByTypeAndSourceIpAndOccurredAtBetween(EventType type, String sourceIp, Instant from, Instant to);

    List<SecurityEvent> findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType type, Long id);

    long countByTypeAndOccurredAtAfter(EventType type, Instant after);

    /** Só as datas: o gráfico por hora não precisa de carregar mensagens, IPs e restantes colunas. */
    @Query("SELECT e.occurredAt FROM SecurityEvent e WHERE e.occurredAt >= :from")
    List<Instant> findOccurredAtSince(Instant from);
}
