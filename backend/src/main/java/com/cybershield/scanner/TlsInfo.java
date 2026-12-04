package com.cybershield.scanner;

import java.time.Instant;

public record TlsInfo(String protocol, String issuer, Instant expiresAt, Long daysLeft, String error) {}
