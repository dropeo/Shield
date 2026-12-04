package com.cybershield.alert;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
public class AlertService {

    private final AlertRepository repository;

    public AlertService(AlertRepository repository) { this.repository = repository; }

    public List<AlertDto> latest() {
        return repository.findTop100ByOrderByCreatedAtDesc().stream().map(AlertDto::from).toList();
    }

    @Transactional
    public AlertDto resolve(Long id, String username) {
        Alert alert = repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alerta não encontrado"));
        if (alert.getStatus() == AlertStatus.OPEN) {
            alert.resolve(username);
        }
        return AlertDto.from(alert);
    }
}
