package com.cybershield.simulator;

import java.util.List;

public record SimulationResult(String scenario, int eventsCreated, int alertsGenerated, List<String> alertTitles) {}
