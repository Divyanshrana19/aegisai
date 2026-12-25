package com.aegisai.gateway.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class DemoUserInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoUserInitializer.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final boolean seedDemoUsers;
    private final String employeePassword;
    private final String adminPassword;

    public DemoUserInitializer(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${aegis.auth.seed-demo-users:true}") boolean seedDemoUsers,
            @Value("${aegis.auth.demo-employee-password}") String employeePassword,
            @Value("${aegis.auth.demo-admin-password}") String adminPassword
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.seedDemoUsers = seedDemoUsers;
        this.employeePassword = employeePassword;
        this.adminPassword = adminPassword;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!seedDemoUsers) {
            return;
        }
        seedIfMissing("employee", "Aarav Mehta (Employee)", employeePassword, Role.EMPLOYEE);
        seedIfMissing("secadmin", "Kavya Nair (Security Admin)", adminPassword, Role.SECURITY_ADMIN);
    }

    private void seedIfMissing(String username, String displayName, String rawPassword, Role role) {
        if (userRepository.findByUsername(username).isPresent()) {
            return;
        }
        userRepository.save(new UserEntity(
                username,
                displayName,
                passwordEncoder.encode(rawPassword),
                role,
                true
        ));
        log.info("Seeded local demo user [username={}, role={}]", username, role);
    }
}
