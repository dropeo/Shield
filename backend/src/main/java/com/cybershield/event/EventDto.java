package com.cybershield.event;

import java.time.Instant;

public record EventDto(Long id, EventType type, Severity severity, String sourceIp, String message,
                       Integer requestsPerMinute, Instant occurredAt) {
    public static EventDto from(SecurityEvent e) {
        return new EventDto(e.getId(), e.getType(), e.getSeverity(), e.getSourceIp(), e.getMessage(),
                e.getRequestsPerMinute(), e.getOccurredAt());
    }
}
