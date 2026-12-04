package com.cybershield.dashboard;

import java.time.Instant;

public record HourlyCount(Instant hour, long count) {}
