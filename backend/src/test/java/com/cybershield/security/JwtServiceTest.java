package com.cybershield.security;

import com.cybershield.user.Role;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private static final String SECRET = "test-secret-with-at-least-32-characters!!";

    @Test
    void generatedTokenReturnsUsername() {
        JwtService service = new JwtService(SECRET, 60_000);
        String token = service.generateToken("admin", Role.ADMIN);
        assertEquals("admin", service.extractUsername(token).orElseThrow());
    }

    @Test
    void tamperedTokenIsRejected() {
        JwtService service = new JwtService(SECRET, 60_000);
        String token = service.generateToken("admin", Role.ADMIN);
        assertTrue(service.extractUsername(token + "x").isEmpty());
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService service = new JwtService(SECRET, -1_000);
        String token = service.generateToken("admin", Role.ADMIN);
        assertTrue(service.extractUsername(token).isEmpty());
    }

    @Test
    void tokenSignedWithOtherKeyIsRejected() {
        JwtService a = new JwtService(SECRET, 60_000);
        JwtService b = new JwtService("another-secret-with-32-characters-min!!", 60_000);
        assertTrue(b.extractUsername(a.generateToken("admin", Role.ADMIN)).isEmpty());
    }
}
