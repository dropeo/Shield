package com.cybershield.scanner;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Set;

/**
 * Valida o alvo antes de qualquer ligação. Sem isto, o scanner podia ser usado para
 * aceder a serviços internos (localhost, rede privada, metadados cloud 169.254.169.254).
 */
public final class UrlGuard {

    private static final Set<Integer> ALLOWED_PORTS = Set.of(80, 443, 8080, 8443);

    private UrlGuard() {}

    public static URI parse(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty() || s.length() > 2048) {
            throw new ScanException("URL inválido");
        }
        if (!s.matches("(?i)^https?://.*")) {
            if (s.contains("://")) {
                throw new ScanException("Só são permitidos URLs http e https");
            }
            s = "https://" + s; // "exemplo.pt" passa a "https://exemplo.pt"
        }
        URI uri;
        try {
            uri = URI.create(s);
        } catch (IllegalArgumentException e) {
            throw new ScanException("URL inválido");
        }
        return validate(uri);
    }

    public static URI validate(URI uri) {
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            throw new ScanException("Só são permitidos URLs http e https");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new ScanException("URL sem domínio válido");
        }
        if (uri.getUserInfo() != null) {
            throw new ScanException("URLs com utilizador/palavra-passe não são permitidos");
        }
        if (uri.getPort() != -1 && !ALLOWED_PORTS.contains(uri.getPort())) {
            throw new ScanException("Porta não permitida (usa 80, 443, 8080 ou 8443)");
        }
        return uri;
    }

    /**
     * Resolve o domínio e recusa se QUALQUER endereço for interno. Devolve um endereço seguro.
     * shortcut: o HttpClient volta a resolver o DNS ao ligar, por isso um DNS rebinding entre esta
     * verificação e a ligação não é coberto; para expor o backend publicamente, ligar ao IP
     * validado (ou usar um proxy de saída). A demo pública usa api/scanner/scan.js, que valida na ligação.
     */
    public static InetAddress resolveSafe(String host) {
        InetAddress[] all;
        try {
            all = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new ScanException("Não foi possível resolver o domínio: " + host);
        }
        for (InetAddress a : all) {
            if (isBlocked(a)) {
                throw new ScanException("Endereço não permitido: aponta para uma rede interna ou reservada");
            }
        }
        return all[0];
    }

    public static boolean isBlocked(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress()) {
            return true;
        }
        byte[] b = a.getAddress();
        if (a instanceof Inet4Address) {
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            return b0 == 0                       // 0.0.0.0/8
                    || b0 >= 240                     // 240.0.0.0/4 (reservado) e broadcast
                    || (b0 == 100 && (b1 & 0xC0) == 0x40) // 100.64.0.0/10 (CGNAT)
                    || (b0 == 192 && b1 == 0 && b[2] == 0)     // 192.0.0.0/24 (atribuições IETF)
                    || (b0 == 198 && (b1 & 0xFE) == 18);  // 198.18.0.0/15 (benchmarking)
        }
        return (b[0] & 0xFE) == 0xFC             // fc00::/7 (IPv6 privado)
                || carriesIpv4(b);
    }

    /** Gamas IPv6 com um IPv4 lá dentro: um gateway pode traduzi-las para um endereço interno. */
    private static boolean carriesIpv4(byte[] b) {
        int g0 = (b[0] & 0xFF) << 8 | (b[1] & 0xFF);
        int g1 = (b[2] & 0xFF) << 8 | (b[3] & 0xFF);
        if (g0 == 0x2002                             // 2002::/16 (6to4)
                || (g0 == 0x2001 && g1 == 0)         // 2001::/32 (Teredo)
                || (g0 == 0x0064 && g1 == 0xFF9B)) { // 64:ff9b::/96 e 64:ff9b:1::/48 (NAT64)
            return true;
        }
        for (int i = 0; i < 12; i++) {
            if (b[i] != 0) return false;
        }
        return true;                                 // ::/96 (compatível com IPv4, obsoleto)
    }
}
