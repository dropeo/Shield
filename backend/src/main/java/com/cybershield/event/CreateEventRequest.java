package com.cybershield.event;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CreateEventRequest(
        @NotNull EventType type,
        @NotNull Severity severity,
        @NotBlank @Size(max = 45) String sourceIp,
        @Size(max = 255) String message,
        @Min(0) Integer requestsPerMinute) {}
