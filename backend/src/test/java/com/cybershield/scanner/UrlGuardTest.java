package com.cybershield.scanner;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.URI;

import static org.junit.jupiter.api.Assertions.*;

class UrlGuardTest {

    private static boolean blocked(String ip) throws Exception {
        return UrlGuard.isBlocked(InetAddress.getByName(ip)); // IP literal: não faz DNS
    }

    @Test
    void internalAddressesAreBlocked() throws Exception {
        assertTrue(blocked("127.0.0.1"));
        assertTrue(blocked("10.0.0.5"));
        assertTrue(blocked("172.16.3.4"));
        assertTrue(blocked("192.168.1.1"));
        assertTrue(blocked("169.254.169.254"));
        assertTrue(blocked("100.64.0.1"));
        assertTrue(blocked("198.18.0.1"));
        assertTrue(blocked("240.0.0.1"));
        assertTrue(blocked("255.255.255.255"));
        assertTrue(blocked("::ffff:127.0.0.1"));
        assertTrue(blocked("0.0.0.0"));
        assertTrue(blocked("::1"));
        assertTrue(blocked("fd00::1"));
    }

    @Test
    void publicAddressesAreAllowed() throws Exception {
        assertFalse(blocked("8.8.8.8"));
        assertFalse(blocked("1.1.1.1"));
    }

    @Test
    void parseAddsHttpsWhenSchemeIsMissing() {
        assertEquals("https", UrlGuard.parse("exemplo.pt").getScheme());
        assertEquals("http", UrlGuard.parse("http://exemplo.pt").getScheme());
    }

    @Test
    void invalidInputsAreRejected() {
        assertThrows(ScanException.class, () -> UrlGuard.parse(""));
        assertThrows(ScanException.class, () -> UrlGuard.parse("ftp://exemplo.pt"));
        assertThrows(ScanException.class, () -> UrlGuard.parse("https://user:pass@exemplo.pt"));
        assertThrows(ScanException.class, () -> UrlGuard.parse("https://exemplo.pt:22"));
        assertThrows(ScanException.class, () -> UrlGuard.validate(URI.create("file:///etc/passwd")));
    }

    @Test
    void localhostIsRejectedAfterResolution() {
        assertThrows(ScanException.class, () -> UrlGuard.resolveSafe("localhost"));
    }
}
