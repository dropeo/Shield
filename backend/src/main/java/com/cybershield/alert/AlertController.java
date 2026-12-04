package com.cybershield.alert;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService service;

    public AlertController(AlertService service) { this.service = service; }

    @GetMapping
    public List<AlertDto> latest() { return service.latest(); }

    /** Encerra o incidente (alerta). */
    @PostMapping("/{id}/resolve")
    public AlertDto resolve(@PathVariable Long id, Authentication authentication) {
        return service.resolve(id, authentication.getName());
    }
}
