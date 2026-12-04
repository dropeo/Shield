package com.cybershield.simulator;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/simulator")
public class SimulatorController {

    private final SimulatorService service;

    public SimulatorController(SimulatorService service) { this.service = service; }

    @PostMapping("/{scenario}")
    public SimulationResult run(@PathVariable String scenario) { return service.run(scenario); }
}
