package com.cybershield.scanner;

import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/scanner")
public class ScannerController {

    private final ScannerService service;

    public ScannerController(ScannerService service) { this.service = service; }

    @PostMapping("/scan")
    public ScanResult scan(@Valid @RequestBody ScanRequest request, Authentication authentication) {
        return service.scan(request, authentication.getName());
    }
}
