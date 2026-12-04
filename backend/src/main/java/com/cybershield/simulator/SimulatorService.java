package com.cybershield.simulator;

import com.cybershield.alert.Alert;
import com.cybershield.event.EventService;
import com.cybershield.event.EventType;
import com.cybershield.event.SecurityEventRepository;
import com.cybershield.event.Severity;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/** Gera eventos FICTÍCIOS (IPs de documentação RFC 5737) e passa-os pela deteção real. */
@Service
public class SimulatorService {

    private static final List<String> IPS = List.of(
            "203.0.113.10", "203.0.113.25", "198.51.100.7", "198.51.100.42", "192.0.2.88");

    private final EventService eventService;
    private final SecurityEventRepository eventRepository;

    public SimulatorService(EventService eventService, SecurityEventRepository eventRepository) {
        this.eventService = eventService;
        this.eventRepository = eventRepository;
    }

    public SimulationResult run(String scenario) {
        return switch (scenario) {
            case "failed-login" -> failedLogin();
            case "brute-force" -> bruteForce();
            case "abnormal-traffic" -> abnormalTraffic();
            case "suspicious-access" -> suspiciousAccess();
            case "admin-activity" -> adminActivity();
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Cenário desconhecido");
        };
    }

    private SimulationResult failedLogin() {
        Run run = new Run("failed-login");
        run.add(eventService.record(EventType.FAILED_LOGIN, Severity.LOW, randomIp(),
                "Login falhado para o utilizador 'maria.silva'", null, Instant.now()));
        return run.result();
    }

    /** 6 falhas do mesmo IP espalhadas por 10 segundos. */
    private SimulationResult bruteForce() {
        Run run = new Run("brute-force");
        String ip = randomIp();
        Instant now = Instant.now();
        for (int i = 5; i >= 0; i--) {
            run.add(eventService.record(EventType.FAILED_LOGIN, Severity.MEDIUM, ip,
                    "Login falhado para o utilizador 'admin'", null, now.minusSeconds(i * 2L)));
        }
        return run.result();
    }

    private SimulationResult abnormalTraffic() {
        Run run = new Run("abnormal-traffic");
        String ip = "192.168.1.10";
        Instant now = Instant.now();
        // sem histórico não há "normal" para comparar: cria uma linha de base (~100 pedidos/min)
        long recent = eventRepository.countByTypeAndOccurredAtAfter(EventType.TRAFFIC, now.minus(24, ChronoUnit.HOURS));
        if (recent < 3) {
            for (int i = 5; i >= 1; i--) {
                run.add(eventService.record(EventType.TRAFFIC, Severity.LOW, ip, "Tráfego normal",
                        80 + ThreadLocalRandom.current().nextInt(41), now.minusSeconds(i * 60L)));
            }
        }
        run.add(eventService.record(EventType.TRAFFIC, Severity.HIGH, ip,
                "Aumento repentino de pedidos HTTP", 5000, now));
        return run.result();
    }

    private SimulationResult suspiciousAccess() {
        Run run = new Run("suspicious-access");
        run.add(eventService.record(EventType.SUSPICIOUS_ACCESS, Severity.MEDIUM, randomIp(),
                "Tentativa de acesso a /admin/config sem permissões", null, Instant.now()));
        return run.result();
    }

    private SimulationResult adminActivity() {
        Run run = new Run("admin-activity");
        run.add(eventService.record(EventType.ADMIN_ACTIVITY, Severity.LOW, "192.168.1.5",
                "Permissões do utilizador 'joao.pereira' alteradas para ADMIN", null, Instant.now()));
        return run.result();
    }

    private static String randomIp() {
        return IPS.get(ThreadLocalRandom.current().nextInt(IPS.size()));
    }

    /** Acumula contagens durante uma simulação. */
    private static final class Run {
        private final String scenario;
        private int events;
        private final List<String> alertTitles = new ArrayList<>();

        Run(String scenario) { this.scenario = scenario; }

        void add(EventService.Recorded recorded) {
            events++;
            for (Alert a : recorded.alerts()) {
                alertTitles.add(a.getTitle());
            }
        }

        SimulationResult result() {
            return new SimulationResult(scenario, events, alertTitles.size(), alertTitles);
        }
    }
}
