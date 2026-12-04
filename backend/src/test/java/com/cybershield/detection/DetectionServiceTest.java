package com.cybershield.detection;

import com.cybershield.alert.Alert;
import com.cybershield.alert.AlertRepository;
import com.cybershield.alert.AlertStatus;
import com.cybershield.event.EventType;
import com.cybershield.event.SecurityEvent;
import com.cybershield.event.SecurityEventRepository;
import com.cybershield.event.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DetectionServiceTest {

    private static final String IP = "203.0.113.5";

    @Mock SecurityEventRepository events;
    @Mock AlertRepository alerts;
    @InjectMocks DetectionService detection;

    @BeforeEach
    void saveReturnsArgument() {
        lenient().when(alerts.save(any(Alert.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    private SecurityEvent failedLogin() {
        return new SecurityEvent(EventType.FAILED_LOGIN, Severity.LOW, IP, "falha", null, Instant.now());
    }

    private SecurityEvent traffic(int rpm, long id) {
        SecurityEvent e = new SecurityEvent(EventType.TRAFFIC, Severity.LOW, "192.168.1.10", "t", rpm, Instant.now());
        ReflectionTestUtils.setField(e, "id", id);
        return e;
    }

    private List<SecurityEvent> history(int samples, int rpm) {
        return java.util.stream.IntStream.range(0, samples)
                .mapToObj(i -> traffic(rpm, i + 1L)).toList();
    }

    @Test
    void fiveFailedLoginsInWindowCreateCriticalAlert() {
        when(events.countByTypeAndSourceIpAndOccurredAtBetween(
                eq(EventType.FAILED_LOGIN), eq(IP), any(Instant.class), any(Instant.class))).thenReturn(5L);

        List<Alert> result = detection.evaluate(failedLogin());

        assertEquals(1, result.size());
        assertEquals(Severity.CRITICAL, result.get(0).getSeverity());
        assertEquals(DetectionService.RULE_BRUTE_FORCE, result.get(0).getRuleName());
        assertEquals(IP, result.get(0).getSourceIp());
    }

    @Test
    void fourFailedLoginsDoNotCreateAlert() {
        when(events.countByTypeAndSourceIpAndOccurredAtBetween(
                eq(EventType.FAILED_LOGIN), eq(IP), any(Instant.class), any(Instant.class))).thenReturn(4L);

        assertTrue(detection.evaluate(failedLogin()).isEmpty());
    }

    @Test
    void bruteForceIsNotDuplicatedWhileAnAlertIsOpen() {
        when(events.countByTypeAndSourceIpAndOccurredAtBetween(
                eq(EventType.FAILED_LOGIN), eq(IP), any(Instant.class), any(Instant.class))).thenReturn(7L);
        when(alerts.existsByRuleNameAndSourceIpAndStatusAndCreatedAtAfter(
                eq(DetectionService.RULE_BRUTE_FORCE), eq(IP), eq(AlertStatus.OPEN), any(Instant.class)))
                .thenReturn(true);

        assertTrue(detection.evaluate(failedLogin()).isEmpty());
    }

    @Test
    void trafficFarAboveHistoryCreatesMediumAlert() {
        SecurityEvent spike = traffic(5000, 50L);
        when(events.findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType.TRAFFIC, 50L)).thenReturn(history(5, 100));

        List<Alert> result = detection.evaluate(spike);

        assertEquals(1, result.size());
        assertEquals(Severity.MEDIUM, result.get(0).getSeverity());
        assertEquals(DetectionService.RULE_TRAFFIC_SPIKE, result.get(0).getRuleName());
    }

    @Test
    void normalTrafficDoesNotCreateAlert() {
        SecurityEvent normal = traffic(120, 50L);
        when(events.findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType.TRAFFIC, 50L)).thenReturn(history(5, 100));

        assertTrue(detection.evaluate(normal).isEmpty());
    }

    @Test
    void trafficWithoutEnoughHistoryDoesNotCreateAlert() {
        SecurityEvent spike = traffic(5000, 50L);
        when(events.findTop20ByTypeAndIdLessThanOrderByIdDesc(EventType.TRAFFIC, 50L)).thenReturn(history(2, 100));

        assertTrue(detection.evaluate(spike).isEmpty());
    }

    @Test
    void suspiciousAccessCreatesMediumAlert() {
        SecurityEvent e = new SecurityEvent(EventType.SUSPICIOUS_ACCESS, Severity.MEDIUM, IP, "acesso", null, Instant.now());

        List<Alert> result = detection.evaluate(e);

        assertEquals(1, result.size());
        assertEquals(Severity.MEDIUM, result.get(0).getSeverity());
    }

    @Test
    void adminActivityOnlyRecordsEvent() {
        SecurityEvent e = new SecurityEvent(EventType.ADMIN_ACTIVITY, Severity.LOW, IP, "perm", null, Instant.now());

        assertTrue(detection.evaluate(e).isEmpty());
    }

    @Test
    void medianHandlesEvenAndOddSizes() {
        assertEquals(3.0, DetectionService.median(List.of(5, 1, 3)));
        assertEquals(2.5, DetectionService.median(List.of(1, 2, 3, 4)));
    }
}
