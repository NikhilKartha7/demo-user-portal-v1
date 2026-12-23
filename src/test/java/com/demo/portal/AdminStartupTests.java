package com.demo.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

@JdbcTest
@Import(UserStore.class)
class AdminStartupTests {

    @Autowired UserStore users;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void clearUsers() {
        jdbc.update("DELETE FROM users");
    }

    @Test
    void startupWithoutPasswordReservesDisabledAdminUntilConfigured() throws Exception {
        PortalApplication application = new PortalApplication();
        application.seedAdmin(users, "").run(null);

        assertThat(users.exists(PortalApplication.ADMIN_USERNAME)).isTrue();
        assertThat(users.create(PortalApplication.ADMIN_USERNAME, "another-password", false)).isFalse();
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, "!disabled")).isEmpty();

        String password = UUID.randomUUID().toString();
        application.seedAdmin(users, password).run(null);
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, password)).isPresent();

        application.seedAdmin(users, "").run(null);
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, password)).isPresent();
    }

    @Test
    void startupWithoutPasswordDisablesLegacyAdminAndMigratesOtherUsers() throws Exception {
        String oldAdminPassword = UUID.randomUUID().toString();
        String userPassword = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                PortalApplication.ADMIN_USERNAME, oldAdminPassword, true);
        jdbc.update("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                "legacy_user", userPassword, false);

        PortalApplication application = new PortalApplication();
        application.seedAdmin(users, "").run(null);
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, oldAdminPassword)).isEmpty();
        assertThat(users.login("legacy_user", userPassword)).isPresent();
        assertThat(jdbc.queryForObject("SELECT password FROM users WHERE username = ?", String.class, "legacy_user"))
                .isNotEqualTo(userPassword);

        String newPassword = UUID.randomUUID().toString();
        application.seedAdmin(users, newPassword).run(null);
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, newPassword)).isPresent();
        assertThat(users.login(PortalApplication.ADMIN_USERNAME, oldAdminPassword)).isEmpty();
    }

    @Test
    void invalidConfiguredPasswordIsRejected() {
        PortalApplication application = new PortalApplication();
        assertThatThrownBy(() -> application.seedAdmin(users, " ").run(null))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> application.seedAdmin(users, "x".repeat(51)).run(null))
                .isInstanceOf(IllegalStateException.class);
    }
}
