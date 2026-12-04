package com.cybershield.config;

import com.cybershield.user.Role;
import com.cybershield.user.User;
import com.cybershield.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Cria utilizadores de demonstração (apenas dados simulados/dev). */
@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner seedUsers(UserRepository repo, PasswordEncoder encoder,
                                @Value("${app.seed.admin-password}") String adminPwd,
                                @Value("${app.seed.analyst-password}") String analystPwd) {
        return args -> {
            if (!repo.existsByUsername("admin")) {
                repo.save(new User("admin", encoder.encode(adminPwd), Role.ADMIN));
            }
            if (!repo.existsByUsername("analyst")) {
                repo.save(new User("analyst", encoder.encode(analystPwd), Role.ANALYST));
            }
        };
    }
}
