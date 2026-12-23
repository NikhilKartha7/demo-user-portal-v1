package com.demo.portal;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class UserStore {

    public record User(long id, String username, String password, boolean admin, Timestamp createdAt) {}

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    public UserStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** @return false if the username is already taken */
    public boolean create(String username, String password, boolean admin) {
        try {
            store(username, password, admin, null);
            return true;
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    private void store(String username, String password, boolean admin, Long id) {
        String hash = encoder.encode(password);
        if (id == null) {
            jdbc.update("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)", username, hash, admin);
        } else {
            jdbc.update("UPDATE users SET password = ? WHERE id = ?", hash, id);
        }
    }

    @Transactional
    public void migrateAndSeed(String adminUsername, String adminPassword) {
        List<User> users = jdbc.query("SELECT * FROM users", (rs, i) -> map(rs));
        for (User user : users) {
            if (!isBcryptHash(user.password())) {
                String password = user.admin() && user.username().equals(adminUsername)
                        ? adminPassword : user.password();
                store(user.username(), password, user.admin(), user.id());
            }
        }
        if (!exists(adminUsername)) {
            create(adminUsername, adminPassword, true);
        }
    }

    private static boolean isBcryptHash(String password) {
        return password.matches("\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{53}");
    }

    public boolean exists(String username) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM users WHERE username = ?", Integer.class, username);
        return n != null && n > 0;
    }

    public Optional<User> login(String username, String password) {
        return jdbc.query("SELECT * FROM users WHERE username = ?", (rs, i) -> map(rs), username).stream()
                .filter(u -> encoder.matches(password, u.password()))
                .findFirst();
    }

    private static User map(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new User(rs.getLong("id"), rs.getString("username"), rs.getString("password"),
                rs.getBoolean("is_admin"), rs.getTimestamp("created_at"));
    }
}
