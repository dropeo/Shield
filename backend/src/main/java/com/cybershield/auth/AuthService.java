package com.cybershield.auth;

import com.cybershield.security.JwtService;
import com.cybershield.user.User;
import com.cybershield.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final JwtService jwtService;

    // 5 senhas erradas seguidas (mesmo IP + utilizador) bloqueiam por 15 min. Em memória: uma instância.
    static final int MAX_FAILURES = 5;
    static final Duration LOCK = Duration.ofMinutes(15);
    private record Failures(int count, Instant last) {}
    private final Map<String, Failures> failures = new ConcurrentHashMap<>();

    public AuthService(AuthenticationManager authenticationManager, UserRepository userRepository, JwtService jwtService) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.jwtService = jwtService;
    }

    public LoginResponse login(LoginRequest request, String clientIp) {
        String key = clientIp + "|" + request.username();
        Instant now = Instant.now();
        // Conta a tentativa antes de verificar a senha: contada depois, muitos pedidos em paralelo passavam todos o limite
        Failures f = failures.compute(key, (k, old) -> {
            if (old == null || old.last().plus(LOCK).isBefore(now)) return new Failures(1, now);
            // já bloqueado: insistir não prolonga o bloqueio
            return old.count() >= MAX_FAILURES ? new Failures(MAX_FAILURES + 1, old.last()) : new Failures(old.count() + 1, now);
        });
        if (f.count() > MAX_FAILURES) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Demasiadas tentativas. Tente mais tarde.");
        }
        try {
            // lança AuthenticationException se as credenciais forem inválidas
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.username(), request.password()));
        } catch (AuthenticationException e) {
            if (failures.size() > 10_000) failures.values().removeIf(x -> x.last().plus(LOCK).isBefore(now));
            throw e;
        }
        failures.remove(key);

        User user = userRepository.findByUsername(request.username())
                .orElseThrow(() -> new BadCredentialsException("Credenciais inválidas"));

        String token = jwtService.generateToken(user.getUsername(), user.getRole());
        return new LoginResponse(token, user.getUsername(), user.getRole(), jwtService.getExpirationMs());
    }
}
