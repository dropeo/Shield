package com.cybershield.scanner;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.time.temporal.ChronoUnit;
import java.time.Instant;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Faz um handshake TLS normal (com validação da cadeia e do nome) e lê protocolo e certificado. */
public final class TlsInspector {

    private static final Pattern CN = Pattern.compile("CN=([^,]+)");

    private TlsInspector() {}

    public static TlsInfo inspect(String host, int port, InetAddress safeAddress) {
        try {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            // fixa o IP já validado (evita nova resolução DNS) mas mantém o nome para SNI/validação
            InetAddress pinned = InetAddress.getByAddress(host, safeAddress.getAddress());
            try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
                socket.connect(new InetSocketAddress(pinned, port), 5000);
                socket.setSoTimeout(5000);
                SSLParameters params = socket.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                try {
                    params.setServerNames(List.of(new SNIHostName(host)));
                } catch (IllegalArgumentException ignored) {
                    // host é um IP literal: sem SNI
                }
                socket.setSSLParameters(params);
                socket.startHandshake();

                SSLSession session = socket.getSession();
                X509Certificate cert = (X509Certificate) session.getPeerCertificates()[0];
                Instant expires = cert.getNotAfter().toInstant();
                long daysLeft = ChronoUnit.DAYS.between(Instant.now(), expires);
                return new TlsInfo(session.getProtocol(), issuerName(cert), expires, daysLeft, null);
            }
        } catch (Exception e) {
            return new TlsInfo(null, null, null, null, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private static String issuerName(X509Certificate cert) {
        String full = cert.getIssuerX500Principal().getName();
        Matcher m = CN.matcher(full);
        return m.find() ? m.group(1) : full;
    }
}
