package com.cybershield.scanner;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** O alvo é interno, por isso é sempre recusado antes de qualquer ligação. */
class ScannerThrottleTest {

    private final MutableClock clock = new MutableClock();
    private final ScannerService service = new ScannerService(clock);

    @Test
    void refusedAttemptsDoNotExtendTheWait() {
        assertThat(scan("ana")).isEqualTo(HttpStatus.BAD_REQUEST);
        clock.advance(3);
        assertThat(scan("ana")).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        clock.advance(3); // 6 s depois da única análise aceite
        assertThat(scan("ana")).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void eachUserHasTheirOwnWait() {
        assertThat(scan("ana")).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(scan("rui")).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    private HttpStatus scan(String user) {
        return catchThrowableOfType(ScanException.class,
                () -> service.scan(new ScanRequest("http://127.0.0.1", true), user)).getStatus();
    }

    private static class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-01-01T10:00:00Z");

        void advance(long seconds) { now = now.plus(Duration.ofSeconds(seconds)); }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }

        @Override public Clock withZone(ZoneId zone) { return this; }

        @Override public Instant instant() { return now; }
    }
}
