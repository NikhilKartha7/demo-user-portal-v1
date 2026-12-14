package com.demo.portal;

import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

@SpringBootApplication
public class PortalApplication {

    static final String ADMIN_USERNAME = "admin";
    static final String ADMIN_PASSWORD = "demo-admin-2026";

    public static void main(String[] args) {
        SpringApplication.run(PortalApplication.class, args);
    }

    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    ApplicationRunner seedAdmin(UserStore users, BCryptPasswordEncoder passwordEncoder) {
        return args -> {
            if (!users.exists(ADMIN_USERNAME)) {
                users.create(ADMIN_USERNAME, passwordEncoder.encode(ADMIN_PASSWORD), true);
            }
        };
    }
}
