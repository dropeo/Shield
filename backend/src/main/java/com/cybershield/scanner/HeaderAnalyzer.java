package com.cybershield.scanner;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.cybershield.scanner.FindingSeverity.*;

/** Regras da análise passiva. Recebe só os cabeçalhos da resposta: nada é enviado ao site. */
public final class HeaderAnalyzer {

    public record Analysis(List<Finding> findings, List<String> passed) {}

    private static final Pattern MAX_AGE = Pattern.compile("max-age\\s*=\\s*\"?(\\d+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern SAME_SITE = Pattern.compile("samesite\\s*=\\s*(lax|strict)");
    private static final Pattern HAS_DIGIT = Pattern.compile("\\d");
    // Fontes que servem para qualquer site: *, só o esquema, ou o esquema com qualquer host (https://*, *:443)
    private static final Pattern ANY_ORIGIN = Pattern.compile("https?:|data:|(https?://)?\\*(:(\\d+|\\*))?");
    private static final Set<String> REFERRER_POLICIES = Set.of("no-referrer", "no-referrer-when-downgrade", "origin",
            "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url");
    private static final long HSTS_MIN_SECONDS = 15_552_000L; // 180 dias

    private HeaderAnalyzer() {}

    public static Analysis analyze(URI uri, HttpHeaders h) {
        List<Finding> f = new ArrayList<>();
        List<String> ok = new ArrayList<>();
        boolean https = "https".equalsIgnoreCase(uri.getScheme());

        if (https) {
            ok.add("Ligação cifrada (HTTPS)");
        } else {
            f.add(new Finding("Transporte", HIGH, "Site sem HTTPS",
                    "A página é servida em HTTP simples: tudo o que o utilizador envia ou recebe pode ser lido ou alterado por quem estiver no caminho.",
                    "Ativar HTTPS com um certificado válido (por exemplo Let's Encrypt) e redirecionar todo o tráfego HTTP para HTTPS."));
        }

        hsts(h, https, f, ok);
        csp(h, f, ok);
        clickjacking(h, f, ok);

        // Um proxy pode repetir o cabeçalho ("nosniff, nosniff"); os browsers leem o primeiro valor
        if (first(h, "x-content-type-options").map(v -> v.split(",", 2)[0].trim().equalsIgnoreCase("nosniff")).orElse(false)) {
            ok.add("X-Content-Type-Options: nosniff");
        } else {
            f.add(new Finding("Cabeçalhos", LOW, "X-Content-Type-Options em falta",
                    "Sem 'nosniff', alguns browsers tentam adivinhar o tipo de ficheiro, o que pode transformar uploads em scripts executáveis.",
                    "Adicionar o cabeçalho X-Content-Type-Options: nosniff."));
        }

        // Numa lista, os browsers usam a última política que conhecem; um nome mal escrito não protege nada
        String referrer = first(h, "referrer-policy")
                .flatMap(v -> Arrays.stream(v.toLowerCase(Locale.ROOT).split(","))
                        .map(String::trim).filter(REFERRER_POLICIES::contains).reduce((a, b) -> b))
                .orElse("");
        if (referrer.equals("unsafe-url") || referrer.equals("no-referrer-when-downgrade")) {
            f.add(new Finding("Privacidade", LOW, "Referrer-Policy permissiva",
                    "'" + referrer + "' envia o URL completo (com parâmetros) a sites externos.",
                    "Usar strict-origin-when-cross-origin (ou mais restritivo)."));
        } else if (!referrer.isEmpty()) {
            ok.add("Referrer-Policy definido");
        } else {
            f.add(new Finding("Privacidade", LOW, "Referrer-Policy em falta",
                    "Sem esta política, o browser pode enviar o URL completo (com parâmetros) a sites externos.",
                    "Adicionar Referrer-Policy: strict-origin-when-cross-origin (ou mais restritivo)."));
        }

        if (first(h, "permissions-policy").isPresent()) {
            ok.add("Permissions-Policy definido");
        } else {
            f.add(new Finding("Cabeçalhos", INFO, "Permissions-Policy em falta",
                    "Permite limitar o acesso a câmara, microfone, geolocalização, etc.",
                    "Definir uma Permissions-Policy que desative o que o site não usa."));
        }

        disclosure(h, f, ok);
        cors(h, f);
        cookies(h, https, f, ok);
        return new Analysis(f, ok);
    }

    public static Analysis analyzeTls(TlsInfo tls) {
        List<Finding> f = new ArrayList<>();
        List<String> ok = new ArrayList<>();
        if (tls == null) {
            return new Analysis(f, ok);
        }
        if (tls.error() != null) {
            f.add(new Finding("TLS", HIGH, "Falha na verificação do certificado/TLS",
                    "A ligação segura não foi validada: " + tls.error(),
                    "Verificar se o certificado é válido, não expirou, cobre este domínio e inclui a cadeia completa."));
            return new Analysis(f, ok);
        }
        ok.add("Certificado válido e de confiança (" + tls.issuer() + ")");

        long days = tls.daysLeft() == null ? Long.MAX_VALUE : tls.daysLeft();
        if (days < 0) {
            f.add(new Finding("TLS", HIGH, "Certificado expirado",
                    "O certificado expirou há " + (-days) + " dia(s).", "Renovar o certificado imediatamente."));
        } else if (days < 14) {
            f.add(new Finding("TLS", MEDIUM, "Certificado perto de expirar",
                    "Faltam " + days + " dia(s) para expirar.", "Renovar já e automatizar a renovação."));
        } else if (days < 30) {
            f.add(new Finding("TLS", LOW, "Certificado expira em breve",
                    "Faltam " + days + " dias.", "Confirmar que a renovação automática está a funcionar."));
        } else {
            ok.add("Certificado válido por mais " + days + " dias");
        }

        String proto = tls.protocol() == null ? "" : tls.protocol();
        if (proto.equals("TLSv1") || proto.equals("TLSv1.1") || proto.equals("SSLv3")) {
            f.add(new Finding("TLS", HIGH, "Protocolo TLS obsoleto (" + proto + ")",
                    "Versões antigas têm falhas conhecidas.", "Desativar TLS 1.0/1.1 e usar TLS 1.2 ou 1.3."));
        } else if (!proto.isEmpty()) {
            ok.add("Protocolo moderno: " + proto);
        }
        return new Analysis(f, ok);
    }

    // ---------- regras individuais ----------

    private static void hsts(HttpHeaders h, boolean https, List<Finding> f, List<String> ok) {
        if (!https) return;
        Optional<String> v = first(h, "strict-transport-security");
        if (v.isEmpty()) {
            f.add(new Finding("Transporte", MEDIUM, "HSTS em falta",
                    "Sem Strict-Transport-Security, um atacante na rede pode forçar o browser a usar HTTP (ataque de downgrade).",
                    "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains."));
            return;
        }
        Matcher m = MAX_AGE.matcher(v.get());
        long maxAge = m.find() ? seconds(m.group(1)) : 0;
        if (maxAge < HSTS_MIN_SECONDS) {
            f.add(new Finding("Transporte", LOW, "HSTS com validade curta",
                    "max-age é de " + maxAge + " segundos; o recomendado é pelo menos 6 meses.",
                    "Aumentar max-age para 31536000 (1 ano)."));
        } else {
            ok.add("HSTS ativo");
        }
    }

    /** O valor vem do site analisado: um número maior do que um long não pode rebentar a análise. */
    private static long seconds(String digits) {
        try {
            return Long.parseLong(digits);
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE;
        }
    }

    private static void csp(HttpHeaders h, List<Finding> f, List<String> ok) {
        Optional<String> v = first(h, "content-security-policy");
        if (v.isEmpty()) {
            f.add(new Finding("Cabeçalhos", MEDIUM, "Content-Security-Policy em falta",
                    "A CSP é a principal defesa em profundidade contra XSS: define de onde a página pode carregar scripts e recursos.",
                    "Definir uma CSP restritiva, por exemplo default-src 'self', e ir abrindo só o necessário."));
            return;
        }
        // Para um script correr tem de passar em todas as políticas, por isso conta a mais restritiva
        ScriptRules scripts = policies(h).stream().map(HeaderAnalyzer::scriptRules)
                .min(Comparator.naturalOrder()).orElse(ScriptRules.OPEN);
        if (scripts == ScriptRules.OPEN) {
            f.add(new Finding("Cabeçalhos", MEDIUM, "CSP não limita os scripts",
                    "A política existe, mas deixa carregar scripts de qualquer origem: contra XSS vale o mesmo que não ter CSP.",
                    "Definir script-src (ou default-src) só com as origens necessárias, sem *, http:, https: nem data:."));
        } else if (scripts == ScriptRules.WEAK) {
            f.add(new Finding("Cabeçalhos", LOW, "CSP permite 'unsafe-inline' ou 'unsafe-eval'",
                    "Isto enfraquece muito a proteção contra XSS.",
                    "Remover estas diretivas e usar nonces ou hashes para scripts inline."));
        } else {
            ok.add("Content-Security-Policy definida");
        }
    }

    /** OPEN: qualquer script entra. WEAK: entram scripts inline ou eval. Só estas regras contam para XSS. */
    private enum ScriptRules { STRICT, WEAK, OPEN }

    private static boolean anyOrigin(String source) {
        return ANY_ORIGIN.matcher(source).matches();
    }

    private static ScriptRules scriptRules(Map<String, List<String>> d) {
        List<String> base = d.getOrDefault("script-src", d.get("default-src"));
        // As tags <script> e os atributos onclick podem ter regras próprias, que substituem o script-src
        List<String> tags = d.getOrDefault("script-src-elem", base);
        List<String> attributes = d.getOrDefault("script-src-attr", base);
        if (tags == null) {
            return ScriptRules.OPEN; // uma CSP só com frame-ancestors, por exemplo, nada diz sobre scripts
        }
        if (!tags.contains("'strict-dynamic'") && tags.stream().anyMatch(HeaderAnalyzer::anyOrigin)) {
            return ScriptRules.OPEN;
        }
        return base == null || base.contains("'unsafe-eval'") || allowsInline(tags) || allowsInline(attributes)
                ? ScriptRules.WEAK : ScriptRules.STRICT;
    }

    /** Os browsers ignoram 'unsafe-inline' ao lado de um nonce ou hash, e os endereços ao lado de 'strict-dynamic'. */
    private static boolean allowsInline(List<String> v) {
        boolean nonceOrHash = v != null && v.stream().anyMatch(s -> s.startsWith("'nonce-") || s.startsWith("'sha"));
        return v == null || (v.contains("'unsafe-inline'") && !nonceOrHash);
    }

    private static void clickjacking(HttpHeaders h, List<Finding> f, List<String> ok) {
        // Um cabeçalho que deixa entrar toda a gente não protege. frame-ancestors, se existir, manda no X-Frame-Options.
        List<List<String>> ancestors = policies(h).stream().map(d -> d.get("frame-ancestors")).filter(Objects::nonNull).toList();
        // Um proxy pode repetir o X-Frame-Options ("DENY, DENY"): protege se todos os valores protegerem
        List<String> frameOptions = Arrays.stream(String.join(",", h.allValues("x-frame-options")).split(","))
                .map(v -> v.trim().toLowerCase(Locale.ROOT)).toList();
        boolean blocked = ancestors.isEmpty()
                ? frameOptions.stream().allMatch(v -> v.equals("deny") || v.equals("sameorigin"))
                : ancestors.stream().anyMatch(list -> list.stream()
                        .noneMatch(HeaderAnalyzer::anyOrigin));
        if (blocked) {
            ok.add("Proteção contra clickjacking");
        } else {
            f.add(new Finding("Cabeçalhos", MEDIUM, "Sem proteção contra clickjacking",
                    "Outro site pode embeber esta página num iframe e enganar o utilizador para clicar em coisas escondidas.",
                    "Adicionar X-Frame-Options: DENY ou a diretiva CSP frame-ancestors 'none'."));
        }
    }

    private static void disclosure(HttpHeaders h, List<Finding> f, List<String> ok) {
        boolean clean = true;
        Optional<String> server = first(h, "server");
        if (server.isPresent() && HAS_DIGIT.matcher(server.get()).find()) {
            clean = false;
            f.add(new Finding("Informação exposta", LOW, "Versão do servidor visível",
                    "O cabeçalho Server revela '" + server.get() + "', o que ajuda atacantes a procurar falhas dessa versão.",
                    "Ocultar a versão (ex.: server_tokens off no nginx, ServerTokens Prod no Apache)."));
        }
        Optional<String> powered = first(h, "x-powered-by");
        if (powered.isPresent()) {
            clean = false;
            f.add(new Finding("Informação exposta", LOW, "Tecnologia visível (X-Powered-By)",
                    "O cabeçalho revela '" + powered.get() + "'.",
                    "Remover o cabeçalho X-Powered-By na configuração da aplicação ou do servidor."));
        }
        if (clean) ok.add("Sem versões de software expostas nos cabeçalhos");
    }

    private static void cors(HttpHeaders h, List<Finding> f) {
        if (first(h, "access-control-allow-origin").map(v -> v.trim().equals("*")).orElse(false)) {
            f.add(new Finding("CORS", INFO, "CORS aberto a qualquer origem",
                    "Access-Control-Allow-Origin: * permite que qualquer site leia as respostas. É normal em APIs públicas, mas arriscado se a resposta for privada.",
                    "Restringir à lista de origens que realmente precisam."));
        }
    }

    private static void cookies(HttpHeaders h, boolean https, List<Finding> f, List<String> ok) {
        List<String> noSecure = new ArrayList<>();
        List<String> noHttpOnly = new ArrayList<>();
        List<String> noSameSite = new ArrayList<>();
        List<String> all = h.allValues("set-cookie");
        for (String raw : all) {
            String[] parts = raw.split(";");
            String name = parts[0].contains("=") ? parts[0].substring(0, parts[0].indexOf('=')).trim() : parts[0].trim();
            List<String> attrs = new ArrayList<>();
            for (int i = 1; i < parts.length; i++) {
                attrs.add(parts[i].trim().toLowerCase(Locale.ROOT));
            }
            if (https && !attrs.contains("secure")) noSecure.add(name);
            if (!attrs.contains("httponly")) noHttpOnly.add(name);
            if (attrs.stream().noneMatch(a -> SAME_SITE.matcher(a).matches())) noSameSite.add(name);
        }
        if (all.isEmpty()) return;
        if (!noSecure.isEmpty()) {
            f.add(new Finding("Cookies", MEDIUM, "Cookies sem flag Secure",
                    "Podem ser enviados em ligações não cifradas. Cookies: " + String.join(", ", noSecure) + ".",
                    "Adicionar o atributo Secure."));
        }
        if (!noHttpOnly.isEmpty()) {
            f.add(new Finding("Cookies", LOW, "Cookies sem flag HttpOnly",
                    "Um script injetado (XSS) consegue lê-los. Cookies: " + String.join(", ", noHttpOnly) + ".",
                    "Adicionar HttpOnly a cookies que o JavaScript não precisa de ler."));
        }
        if (!noSameSite.isEmpty()) {
            f.add(new Finding("Cookies", LOW, "Cookies sem proteção SameSite",
                    "Sem SameSite, ou com SameSite=None, há maior exposição a ataques CSRF. Cookies: " + String.join(", ", noSameSite) + ".",
                    "Adicionar SameSite=Lax ou Strict."));
        }
        if (noSecure.isEmpty() && noHttpOnly.isEmpty() && noSameSite.isEmpty()) {
            ok.add("Cookies com flags de segurança");
        }
    }

    /** Uma página pode enviar várias CSP (cabeçalho repetido ou separadas por vírgulas) e todas se aplicam. */
    private static List<Map<String, List<String>>> policies(HttpHeaders h) {
        return h.allValues("content-security-policy").stream()
                .flatMap(v -> Arrays.stream(v.split(",")))
                .filter(p -> !p.isBlank())
                .map(HeaderAnalyzer::directives)
                .toList();
    }

    /** CSP como diretiva -> valores; se uma diretiva se repetir, os browsers usam a primeira. */
    private static Map<String, List<String>> directives(String csp) {
        Map<String, List<String>> out = new HashMap<>();
        for (String part : csp.toLowerCase(Locale.ROOT).split(";")) {
            String[] words = part.trim().split("\\s+");
            if (!words[0].isEmpty()) {
                out.putIfAbsent(words[0], List.of(words).subList(1, words.length));
            }
        }
        return out;
    }

    private static Optional<String> first(HttpHeaders h, String name) {
        return h.firstValue(name).map(String::trim).filter(s -> !s.isEmpty());
    }
}
