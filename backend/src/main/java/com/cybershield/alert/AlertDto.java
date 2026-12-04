package com.cybershield.alert;

import com.cybershield.event.Severity;

import java.time.Instant;

public record AlertDto(Long id, Severity severity, String ruleName, String title, String description,
                       String sourceIp, AlertStatus status, Instant createdAt, Instant resolvedAt,
                       String resolvedBy) {
    public static AlertDto from(Alert a) {
        return new AlertDto(a.getId(), a.getSeverity(), a.getRuleName(), a.getTitle(), a.getDescription(),
                a.getSourceIp(), a.getStatus(), a.getCreatedAt(), a.getResolvedAt(), a.getResolvedBy());
    }
}
