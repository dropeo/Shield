package com.cybershield.scanner;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record ScanResult(String url, String finalUrl, Integer statusCode, List<String> redirectChain,
                         Instant scannedAt, int score, String grade, TlsInfo tls,
                         List<Finding> findings, List<String> passedChecks, Map<String, String> headers) {}
