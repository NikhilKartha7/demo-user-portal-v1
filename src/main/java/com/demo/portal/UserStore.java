package com.demo.portal;

import java.sql.Timestamp;
import java.util.Optional;
import java.util.List;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Repository;

@Repository
public class UserStore {

    public record User(long id, String username, String password, boolean admin, Timestamp createdAt) {}

    private final JdbcTemplate jdbc;
    private final BCryptPasswordEncoder encoder;

    public UserStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        this.encoder = new BCryptPasswordEncoder();
        migratePasswords();
    }

    private void migratePasswords() {
        List<User> users = jdbc.query("SELECT * FROM users", (rs, i) -> map(rs));
        for (User user : users) {
            if (!user.password.startsWith("$2a$")) {
                String hashedPassword = encoder.encode(user.password);
                jdbc.update("UPDATE users SET password = ? WHERE id = ?", hashedPassword, user.id);
            }
        }
    }

    public boolean create(String username, String password, boolean admin) {
        try {
            String hashedPassword = encoder.encode(password);
            jdbc.update("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)", username, hashedPassword, admin);
            return true;
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    public boolean exists(String username) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM users WHERE username = ?", Integer.class, username);
        return n != null && n > 0;
    }

    public Optional<User> login(String username, String password) {
        return jdbc.query("SELECT * FROM users WHERE username = ?", (rs, i) -> map(rs), username).stream()
                .filter(u -> encoder.matches(password, u.password))
                .findFirst();
    }

    private static User map(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new User(rs.getLong("id"), rs.getString("username"), rs.getString("password"),
                rs.getBoolean("is_admin"), rs.getTimestamp("created_at"));
    }
}
