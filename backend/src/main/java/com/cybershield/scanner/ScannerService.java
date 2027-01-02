package com.cybershield.scanner;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Scanner PASSIVO: 1 pedido GET normal (a seguir redirecionamentos) + 1 handshake TLS.
 * Não envia payloads, não testa exploits, não varre portas.
 */
@Service
public class ScannerService {

    static final int MAX_REDIRECTS = 5;
    private static final Duration MIN_INTERVAL = Duration.ofSeconds(5);
    private static final String USER_AGENT = "CyberShield-Scanner/1.0 (passive security headers check)";

    private final HttpClient client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER) // seguimos à mão para validar cada salto
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private final Map<String, Instant> lastScanByUser = new ConcurrentHashMap<>();
    private final Clock clock;

    public ScannerService() { this(Clock.systemUTC()); }

    ScannerService(Clock clock) { this.clock = clock; }

    public ScanResult scan(ScanRequest request, String username) {
        if (!request.authorized()) {
            throw new ScanException("Tens de confirmar que o site é teu ou que tens autorização para o analisar");
        }
        throttle(username);

        URI start = UrlGuard.parse(request.url());
        List<String> chain = new ArrayList<>();
        URI current = start;
        HttpResponse<InputStream> response = null;
        InetAddress lastSafe = null;

        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            lastSafe = UrlGuard.resolveSafe(current.getHost());
            response = fetch(current);
            chain.add(current + "  →  " + response.statusCode());

            int code = response.statusCode();
            String location = response.headers().firstValue("location").orElse(null);
            if (code >= 300 && code < 400 && location != null) {
                if (hop == MAX_REDIRECTS) {
                    throw new ScanException("Demasiados redirecionamentos", HttpStatus.BAD_GATEWAY);
                }
                try {
                    current = UrlGuard.validate(current.resolve(location));
                } catch (IllegalArgumentException e) {
                    throw new ScanException("Redirecionamento inválido", HttpStatus.BAD_GATEWAY);
                }
            } else {
                break;
            }
        }

        TlsInfo tls = null;
        if ("https".equalsIgnoreCase(current.getScheme())) {
            int port = current.getPort() == -1 ? 443 : current.getPort();
            tls = TlsInspector.inspect(current.getHost(), port, lastSafe);
        }

        HeaderAnalyzer.Analysis headerPart = HeaderAnalyzer.analyze(current, response.headers());
        HeaderAnalyzer.Analysis tlsPart = HeaderAnalyzer.analyzeTls(tls);

        List<Finding> findings = new ArrayList<>(headerPart.findings());
        findings.addAll(tlsPart.findings());
        findings.sort(Comparator.comparing(Finding::severity).reversed());

        List<String> passed = new ArrayList<>(headerPart.passed());
        passed.addAll(tlsPart.passed());
        if ("http".equalsIgnoreCase(start.getScheme()) && "https".equalsIgnoreCase(current.getScheme())) {
            passed.add("Redireciona HTTP para HTTPS");
        }

        int score = score(findings);
        return new ScanResult(start.toString(), current.toString(), response.statusCode(), chain,
                Instant.now(), score, grade(score), tls, findings, passed, flatten(response));
    }

    static int score(List<Finding> findings) {
        int s = 100;
        for (Finding f : findings) {
            s -= switch (f.severity()) {
                case HIGH -> 20;
                case MEDIUM -> 10;
                case LOW -> 4;
                case INFO -> 0;
            };
        }
        return Math.max(s, 0);
    }

    static String grade(int score) {
        if (score >= 90) return "A";
        if (score >= 80) return "B";
        if (score >= 65) return "C";
        if (score >= 50) return "D";
        return "F";
    }

    private HttpResponse<InputStream> fetch(URI uri) {
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(8))
                .header("User-Agent", USER_AGENT)
                .GET()
                .build();
        try {
            HttpResponse<InputStream> res = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            res.body().close(); // só precisamos dos cabeçalhos, não descarregamos a página
            return res;
        } catch (IOException e) {
            throw new ScanException("Não foi possível ligar ao site (" + e.getClass().getSimpleName() + ")",
                    HttpStatus.BAD_GATEWAY);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScanException("Análise interrompida", HttpStatus.BAD_GATEWAY);
        }
    }

    private void throttle(String username) {
        Instant now = clock.instant();
        // Um pedido recusado não conta: quem insistia recomeçava a espera e nunca mais conseguia analisar
        lastScanByUser.compute(username, (user, previous) -> {
            if (previous != null && Duration.between(previous, now).compareTo(MIN_INTERVAL) < 0) {
                throw new ScanException("Aguarda alguns segundos entre análises", HttpStatus.TOO_MANY_REQUESTS);
            }
            return now;
        });
    }

    private static Map<String, String> flatten(HttpResponse<?> res) {
        Map<String, String> out = new TreeMap<>();
        res.headers().map().forEach((k, v) -> out.put(k, String.join("; ", v)));
        return out;
    }
}
