package com.xunim.authservice.config;

import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;
import com.xunim.authservice.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.EnumSet;
import java.util.Locale;

@Component
public class BootstrapAdminRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

    private final BootstrapAdminProperties properties;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public BootstrapAdminRunner(
            BootstrapAdminProperties properties,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.properties = properties;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (!properties.enabled()) {
            return;
        }
        if (properties.password() == null || properties.password().length() < 8) {
            throw new IllegalStateException(
                    "BOOTSTRAP_ADMIN_PASSWORD must be at least 8 characters when bootstrap admin is enabled.");
        }

        String normalizedEmail = properties.email().trim().toLowerCase(Locale.ROOT);
        String username = properties.username().trim();
        if (userRepository.existsByUsernameIgnoreCase(username)
                || userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            return;
        }

        User admin = new User(
                username,
                normalizedEmail,
                passwordEncoder.encode(properties.password()),
                EnumSet.of(Role.ROLE_USER, Role.ROLE_ADMIN));
        userRepository.save(admin);
        log.info("Bootstrapped initial admin user '{}'", username);
    }
}
