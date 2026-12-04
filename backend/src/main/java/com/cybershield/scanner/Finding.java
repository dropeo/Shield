package com.cybershield.scanner;

public record Finding(String category, FindingSeverity severity, String title,
                      String description, String recommendation) {}
