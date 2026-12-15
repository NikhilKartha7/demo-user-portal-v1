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
    ApplicationRunner seedAdmin(UserStore users) {
        return args -> {
            if (!users.exists(ADMIN_USERNAME)) {
                BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
                users.create(ADMIN_USERNAME, encoder.encode(ADMIN_PASSWORD), true);
            }
        };
    }
}
