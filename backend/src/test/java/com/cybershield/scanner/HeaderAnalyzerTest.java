package com.cybershield.scanner;

import com.cybershield.scanner.HeaderAnalyzer.Analysis;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class HeaderAnalyzerTest {

    private static HttpHeaders headers(Map<String, List<String>> map) {
        return HttpHeaders.of(map, (k, v) -> true);
    }

    private static boolean has(Analysis a, String titleFragment, FindingSeverity sev) {
        return a.findings().stream().anyMatch(f -> f.title().contains(titleFragment) && f.severity() == sev);
    }

    @Test
    void httpSiteIsHighSeverity() {
        Analysis a = HeaderAnalyzer.analyze(URI.create("http://exemplo.test"), headers(Map.of()));
        assertTrue(has(a, "sem HTTPS", FindingSeverity.HIGH));
    }

    @Test
    void bareHttpsSiteMissesMainHeaders() {
        Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), headers(Map.of()));
        assertTrue(has(a, "HSTS em falta", FindingSeverity.MEDIUM));
        assertTrue(has(a, "Content-Security-Policy em falta", FindingSeverity.MEDIUM));
        assertTrue(has(a, "clickjacking", FindingSeverity.MEDIUM));
        assertTrue(has(a, "X-Content-Type-Options", FindingSeverity.LOW));
    }

    @Test
    void wellConfiguredSiteHasNoMediumOrHighFindings() {
        HttpHeaders h = headers(Map.of(
                "strict-transport-security", List.of("max-age=31536000; includeSubDomains"),
                "content-security-policy", List.of("default-src 'self'; frame-ancestors 'none'"),
                "x-content-type-options", List.of("nosniff"),
                "referrer-policy", List.of("strict-origin-when-cross-origin"),
                "permissions-policy", List.of("camera=()")));
        Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h);
        assertTrue(a.findings().isEmpty(), a.findings().toString());
        assertFalse(a.passed().isEmpty());
    }

    @Test
    void nosniffRepeatedByAProxyIsStillNosniff() {
        for (String value : List.of("nosniff, nosniff", "NoSniff,nosniff")) {
            HttpHeaders h = headers(Map.of("x-content-type-options", List.of(value)));
            assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "X-Content-Type-Options", FindingSeverity.LOW), value);
        }
        HttpHeaders wrongFirst = headers(Map.of("x-content-type-options", List.of("none, nosniff")));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), wrongFirst), "X-Content-Type-Options", FindingSeverity.LOW));
    }

    @Test
    void unsafeInlineCspIsFlagged() {
        HttpHeaders h = headers(Map.of("content-security-policy", List.of("script-src 'self' 'unsafe-inline'")));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "unsafe-inline", FindingSeverity.LOW));
    }

    @Test
    void framePolicyOpenToEveryoneIsNotProtection() {
        for (Map<String, List<String>> open : List.of(
                Map.of("x-frame-options", List.of("ALLOWALL")),
                Map.of("content-security-policy", List.of("frame-ancestors *"), "x-frame-options", List.of("DENY")))) {
            assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), headers(open)), "clickjacking", FindingSeverity.MEDIUM));
        }
        assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"),
                headers(Map.of("x-frame-options", List.of("sameorigin")))), "clickjacking", FindingSeverity.MEDIUM));
    }

    @Test
    void unsafeInlineOutsideScriptsIsNotFlagged() {
        for (String csp : List.of("default-src 'self'; style-src 'self' 'unsafe-inline'", "script-src 'nonce-abc' 'unsafe-inline'")) {
            HttpHeaders h = headers(Map.of("content-security-policy", List.of(csp)));
            assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "unsafe-inline", FindingSeverity.LOW), csp);
        }
    }

    @Test
    void cspThatLetsAnyScriptInIsNotXssProtection() {
        for (String csp : List.of("frame-ancestors 'none'", "upgrade-insecure-requests", "script-src * 'unsafe-inline'", "default-src https: data:")) {
            HttpHeaders h = headers(Map.of("content-security-policy", List.of(csp)));
            assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "não limita os scripts", FindingSeverity.MEDIUM), csp);
        }
        for (String csp : List.of("default-src 'self'; img-src * data:", "script-src 'none'", "script-src 'nonce-abc' 'strict-dynamic' https:")) {
            HttpHeaders h = headers(Map.of("content-security-policy", List.of(csp)));
            assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "não limita os scripts", FindingSeverity.MEDIUM), csp);
        }
    }

    @Test
    void repeatedHeadersAreAllRead() {
        for (List<String> csp : List.of(List.of("default-src 'self'", "frame-ancestors 'none'"), List.of("default-src 'self', frame-ancestors 'none'"))) {
            Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), headers(Map.of("content-security-policy", csp)));
            assertFalse(has(a, "clickjacking", FindingSeverity.MEDIUM), csp.toString());
            assertFalse(has(a, "não limita os scripts", FindingSeverity.MEDIUM), csp.toString());
        }
        assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"),
                headers(Map.of("x-frame-options", List.of("SAMEORIGIN, SAMEORIGIN")))), "clickjacking", FindingSeverity.MEDIUM));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"),
                headers(Map.of("x-frame-options", List.of("DENY", "ALLOWALL")))), "clickjacking", FindingSeverity.MEDIUM));
    }

    @Test
    void referrerPolicyThatLeaksUrlsIsFlagged() {
        HttpHeaders h = headers(Map.of("referrer-policy", List.of("unsafe-url")));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "Referrer-Policy permissiva", FindingSeverity.LOW));
    }

    @Test
    void referrerPolicyThatBrowsersDoNotKnowIsSkipped() {
        URI uri = URI.create("https://exemplo.test");
        HttpHeaders typo = headers(Map.of("referrer-policy", List.of("strict-origin-cross-origin")));
        assertTrue(has(HeaderAnalyzer.analyze(uri, typo), "Referrer-Policy em falta", FindingSeverity.LOW));
        HttpHeaders list = headers(Map.of("referrer-policy", List.of("unsafe-url, typo")));
        assertTrue(has(HeaderAnalyzer.analyze(uri, list), "Referrer-Policy permissiva", FindingSeverity.LOW));
    }

    @Test
    void shortHstsIsFlagged() {
        HttpHeaders h = headers(Map.of("strict-transport-security", List.of("max-age=300")));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "HSTS com validade curta", FindingSeverity.LOW));
    }

    @Test
    void quotedOrHugeHstsMaxAgeIsAccepted() {
        for (String value : List.of("max-age=\"31536000\"", "max-age=99999999999999999999")) {
            Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"),
                    headers(Map.of("strict-transport-security", List.of(value))));
            assertTrue(a.passed().contains("HSTS ativo"), value);
        }
    }

    @Test
    void serverVersionAndPoweredByAreFlagged() {
        HttpHeaders h = headers(Map.of("server", List.of("Apache/2.4.41"), "x-powered-by", List.of("PHP/7.4")));
        Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h);
        assertTrue(has(a, "Versão do servidor", FindingSeverity.LOW));
        assertTrue(has(a, "X-Powered-By", FindingSeverity.LOW));
    }

    @Test
    void serverWithoutVersionIsNotFlagged() {
        HttpHeaders h = headers(Map.of("server", List.of("nginx")));
        assertFalse(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "Versão do servidor", FindingSeverity.LOW));
    }

    @Test
    void insecureCookiesAreFlaggedWithTheirNames() {
        HttpHeaders h = headers(Map.of("set-cookie", List.of("sessao=abc123; Path=/")));
        Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h);
        assertTrue(a.findings().stream().anyMatch(f -> f.title().contains("Secure") && f.description().contains("sessao")));
        assertTrue(has(a, "HttpOnly", FindingSeverity.LOW));
        assertTrue(has(a, "SameSite", FindingSeverity.LOW));
    }

    @Test
    void sameSiteNoneIsNotCsrfProtection() {
        HttpHeaders h = headers(Map.of("set-cookie", List.of("sessao=abc; Secure; HttpOnly; SameSite=None")));
        assertTrue(has(HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h), "SameSite", FindingSeverity.LOW));
    }

    @Test
    void secureCookieProducesNoCookieFindings() {
        HttpHeaders h = headers(Map.of("set-cookie", List.of("sessao=abc; Secure; HttpOnly; SameSite=Lax")));
        Analysis a = HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), h);
        assertTrue(a.findings().stream().noneMatch(f -> f.category().equals("Cookies")));
    }

    @Test
    void expiredCertificateIsHigh() {
        TlsInfo tls = new TlsInfo("TLSv1.3", "CA Teste", Instant.now().minusSeconds(86400 * 3), -3L, null);
        assertTrue(has(HeaderAnalyzer.analyzeTls(tls), "expirado", FindingSeverity.HIGH));
    }

    @Test
    void certificateExpiringSoonIsMedium() {
        TlsInfo tls = new TlsInfo("TLSv1.3", "CA Teste", Instant.now().plusSeconds(86400 * 5), 5L, null);
        assertTrue(has(HeaderAnalyzer.analyzeTls(tls), "perto de expirar", FindingSeverity.MEDIUM));
    }

    @Test
    void tlsHandshakeErrorIsHigh() {
        TlsInfo tls = new TlsInfo(null, null, null, null, "SSLHandshakeException: PKIX path building failed");
        assertTrue(has(HeaderAnalyzer.analyzeTls(tls), "Falha na verificação", FindingSeverity.HIGH));
    }

    @Test
    void healthyCertificateHasNoFindings() {
        TlsInfo tls = new TlsInfo("TLSv1.3", "CA Teste", Instant.now().plusSeconds(86400 * 90), 90L, null);
        assertTrue(HeaderAnalyzer.analyzeTls(tls).findings().isEmpty());
    }

    @Test
    void scoreAndGrade() {
        assertEquals(100, ScannerService.score(List.of()));
        assertEquals(70, ScannerService.score(List.of(
                new Finding("x", FindingSeverity.HIGH, "a", "d", "r"),
                new Finding("x", FindingSeverity.MEDIUM, "b", "d", "r"))));
        assertEquals("A", ScannerService.grade(95));
        assertEquals("F", ScannerService.grade(20));
    }

    @Test
    void wildcardHostWithSchemeOrPortStillMeansAnySite() {
        for (String any : List.of("https://*", "http://*", "*:443", "https://*:*")) {
            assertTrue(has(csp("script-src " + any), "não limita os scripts", FindingSeverity.MEDIUM), any);
            assertTrue(has(csp("frame-ancestors " + any), "clickjacking", FindingSeverity.MEDIUM), any);
        }
        assertFalse(has(csp("script-src https://*.exemplo.test"), "não limita os scripts", FindingSeverity.MEDIUM));
        assertFalse(has(csp("frame-ancestors https://*.exemplo.test"), "clickjacking", FindingSeverity.MEDIUM));
    }

    @Test
    void scriptSrcElemAndAttrReplaceScriptSrc() {
        assertTrue(has(csp("script-src 'self'; script-src-elem *"), "não limita os scripts", FindingSeverity.MEDIUM));
        assertTrue(has(csp("default-src 'self'; script-src-attr 'unsafe-inline'"), "unsafe-inline", FindingSeverity.LOW));
        assertTrue(csp("script-src 'self'; script-src-elem 'self' https://cdn.exemplo").passed().contains("Content-Security-Policy definida"));
        assertFalse(has(csp("script-src *; script-src-elem 'self'; script-src-attr 'none'"), "não limita os scripts", FindingSeverity.MEDIUM));
    }

    private static Analysis csp(String value) {
        return HeaderAnalyzer.analyze(URI.create("https://exemplo.test"), headers(Map.of("content-security-policy", List.of(value))));
    }
}
