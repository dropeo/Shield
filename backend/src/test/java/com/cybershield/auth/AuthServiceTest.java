package com.cybershield.auth;

import com.cybershield.security.JwtService;
import com.cybershield.user.Role;
import com.cybershield.user.User;
import com.cybershield.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock AuthenticationManager authenticationManager;
    @Mock UserRepository userRepository;
    @Mock JwtService jwtService;
    @InjectMocks AuthService authService;

    @Test
    void validCredentialsReturnToken() {
        User user = new User("admin", "hash", Role.ADMIN);
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(user));
        when(jwtService.generateToken("admin", Role.ADMIN)).thenReturn("jwt-token");
        when(jwtService.getExpirationMs()).thenReturn(3600000L);

        LoginResponse res = authService.login(new LoginRequest("admin", "admin123"), "10.0.0.1");

        assertEquals("jwt-token", res.token());
        assertEquals(Role.ADMIN, res.role());
        verify(authenticationManager).authenticate(any(UsernamePasswordAuthenticationToken.class));
    }

    @Test
    void invalidCredentialsPropagateAndNoTokenIsIssued() {
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("bad"));

        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("admin", "wrong"), "10.0.0.1"));
        verifyNoInteractions(jwtService);
    }

    @Test
    void fiveWrongPasswordsLockTheLoginForThatIp() {
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("bad"));
        for (int i = 0; i < 5; i++) {
            assertThrows(BadCredentialsException.class,
                    () -> authService.login(new LoginRequest("admin", "wrong"), "10.0.0.9"));
        }

        var locked = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> authService.login(new LoginRequest("admin", "admin123"), "10.0.0.9"));
        assertEquals(429, locked.getStatusCode().value());
        verify(authenticationManager, times(5)).authenticate(any());
        // outro IP não fica bloqueado
        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("admin", "wrong"), "10.0.0.10"));
    }

    @Test
    void attemptsThatArriveWhileOthersAreBeingCheckedAlsoCount() {
        int[] checked = {0};
        // cada verificação faz entrar outra tentativa antes de terminar, como num ataque em paralelo
        when(authenticationManager.authenticate(any())).thenAnswer(inv -> {
            if (++checked[0] < 20) {
                assertThrows(RuntimeException.class,
                        () -> authService.login(new LoginRequest("admin", "wrong"), "10.0.0.11"));
            }
            throw new BadCredentialsException("bad");
        });

        assertThrows(BadCredentialsException.class,
                () -> authService.login(new LoginRequest("admin", "wrong"), "10.0.0.11"));
        assertEquals(AuthService.MAX_FAILURES, checked[0]);
    }
}
