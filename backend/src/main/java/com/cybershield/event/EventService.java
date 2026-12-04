package com.cybershield.event;

import com.cybershield.alert.Alert;
import com.cybershield.detection.DetectionService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

@Service
public class EventService {

    /** Evento guardado + alertas que a deteção gerou por causa dele. */
    public record Recorded(SecurityEvent event, List<Alert> alerts) {}

    private final SecurityEventRepository repository;
    private final DetectionService detection;

    public EventService(SecurityEventRepository repository, DetectionService detection) {
        this.repository = repository;
        this.detection = detection;
    }

    @Transactional
    public Recorded record(EventType type, Severity severity, String sourceIp, String message,
                           Integer requestsPerMinute, Instant occurredAt) {
        SecurityEvent saved = repository.save(
                new SecurityEvent(type, severity, sourceIp, message, requestsPerMinute, occurredAt));
        return new Recorded(saved, detection.evaluate(saved));
    }

    public EventDto create(CreateEventRequest req) {
        Recorded r = record(req.type(), req.severity(), req.sourceIp(), req.message(),
                req.requestsPerMinute(), Instant.now());
        return EventDto.from(r.event());
    }

    public List<EventDto> latest() {
        return repository.findTop100ByOrderByOccurredAtDesc().stream().map(EventDto::from).toList();
    }
}
