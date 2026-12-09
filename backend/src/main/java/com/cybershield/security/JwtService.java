package com.cybershield.security;

import com.cybershield.user.Role;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Optional;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    // Valor por omissão do application.yml: serve para desenvolvimento, nunca para produção
    static final String DEV_SECRET = "dev-only-secret-change-me-please-32chars-min";

    private final SecretKey key;
    private final long expirationMs;
    // Imutável e thread-safe: criado no arranque em vez de em cada pedido com token
    private final JwtParser parser;

    public JwtService(@Value("${app.jwt.secret}") String secret,
                      @Value("${app.jwt.expiration-ms}") long expirationMs) {
        if (DEV_SECRET.equals(secret)) {
            log.warn("JWT_SECRET não definido: a usar o segredo de desenvolvimento. Defina JWT_SECRET em produção.");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
        this.parser = Jwts.parser().verifyWith(key).build();
    }

    public String generateToken(String username, Role role) {
        Date now = new Date();
        return Jwts.builder()
                .subject(username)
                .claim("role", role.name())
                .issuedAt(now)
                .expiration(new Date(now.getTime() + expirationMs))
                .signWith(key)
                .compact();
    }

    /** Devolve o username se o token for válido e não tiver expirado. */
    public Optional<String> extractUsername(String token) {
        try {
            return Optional.ofNullable(
                    parser.parseSignedClaims(token).getPayload().getSubject());
        } catch (JwtException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public long getExpirationMs() { return expirationMs; }
}
