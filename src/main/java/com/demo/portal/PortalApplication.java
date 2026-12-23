package com.demo.portal;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class PortalApplication {

    static final String ADMIN_USERNAME = "admin";

    public static void main(String[] args) {
        SpringApplication.run(PortalApplication.class, args);
    }

    @Bean
    ApplicationRunner seedAdmin(UserStore users, @Value("${portal.admin.password:}") String adminPassword) {
        return args -> {
            if (!adminPassword.isEmpty() && (adminPassword.isBlank() || adminPassword.length() > 50)) {
                throw new IllegalStateException("An administrator password, if configured, must be nonblank and at most 50 characters.");
            }
            users.migrateAndSeed(ADMIN_USERNAME, adminPassword);
        };
    }
}
