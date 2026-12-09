package com.cybershield.alert;

import com.cybershield.event.Severity;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
// Contadores do dashboard filtram por estado e severidade
@Table(name = "alerts", indexes = {
        @Index(name = "idx_alerts_status_severity", columnList = "status, severity")
})
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Severity severity;

    @Column(nullable = false, length = 50)
    private String ruleName;

    @Column(nullable = false, length = 120)
    private String title;

    @Column(length = 500)
    private String description;

    @Column(length = 45)
    private String sourceIp;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private AlertStatus status = AlertStatus.OPEN;

    @Column(nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    private Instant resolvedAt;

    @Column(length = 50)
    private String resolvedBy;

    protected Alert() {}

    public Alert(Severity severity, String ruleName, String title, String description, String sourceIp) {
        this.severity = severity;
        this.ruleName = ruleName;
        this.title = title;
        this.description = description;
        this.sourceIp = sourceIp;
    }

    public void resolve(String username) {
        this.status = AlertStatus.RESOLVED;
        this.resolvedAt = Instant.now();
        this.resolvedBy = username;
    }

    public Long getId() { return id; }
    public Severity getSeverity() { return severity; }
    public String getRuleName() { return ruleName; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getSourceIp() { return sourceIp; }
    public AlertStatus getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getResolvedAt() { return resolvedAt; }
    public String getResolvedBy() { return resolvedBy; }
}
