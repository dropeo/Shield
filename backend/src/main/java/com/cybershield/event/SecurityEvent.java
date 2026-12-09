package com.cybershield.event;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
// occurredAt: gráfico das últimas 24 h e listagem mais recente.
// type + sourceIp + occurredAt: regras de deteção que contam eventos do mesmo IP numa janela de tempo.
@Table(name = "security_events", indexes = {
        @Index(name = "idx_events_occurred_at", columnList = "occurredAt"),
        @Index(name = "idx_events_type_ip_time", columnList = "type, sourceIp, occurredAt")
})
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private EventType type;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Severity severity;

    @Column(nullable = false, length = 45)
    private String sourceIp;

    @Column(length = 255)
    private String message;

    /** Só preenchido em eventos de tráfego (pedidos por minuto). */
    private Integer requestsPerMinute;

    @Column(nullable = false)
    private Instant occurredAt;

    protected SecurityEvent() {}

    public SecurityEvent(EventType type, Severity severity, String sourceIp, String message,
                         Integer requestsPerMinute, Instant occurredAt) {
        this.type = type;
        this.severity = severity;
        this.sourceIp = sourceIp;
        this.message = message;
        this.requestsPerMinute = requestsPerMinute;
        this.occurredAt = occurredAt;
    }

    public Long getId() { return id; }
    public EventType getType() { return type; }
    public Severity getSeverity() { return severity; }
    public String getSourceIp() { return sourceIp; }
    public String getMessage() { return message; }
    public Integer getRequestsPerMinute() { return requestsPerMinute; }
    public Instant getOccurredAt() { return occurredAt; }
}
