package com.moole.vulnapp.service;

import com.moole.vulnapp.model.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.sql.*;
import java.util.*;

/**
 * Service layer taint flows — SQLi passing through service method
 * CWE-89: SQL Injection (multi-hop taint)
 */
@Service
public class UserService {

    @Autowired
    private DataSource dataSource;

    public Connection getConnection() throws SQLException {
        return dataSource.getConnection();
    }

    // CWE-89: SQLi — input flows from controller through service into query
    public List<User> findByRole(String role) throws SQLException {
        Connection conn = dataSource.getConnection();
        String sql = "SELECT * FROM users WHERE role = '" + role + "'"; // SINK: SQLi
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql);
        List<User> result = new ArrayList<>();
        while (rs.next()) {
            User u = new User();
            u.setId(rs.getLong("id"));
            u.setName(rs.getString("name"));
            result.add(u);
        }
        return result;
    }

    // CWE-89: SQLi via PreparedStatement built incorrectly (string concat)
    public Optional<User> findByEmail(String email) throws SQLException {
        Connection conn = dataSource.getConnection();
        // Developer mistakenly still concatenates after switching to PreparedStatement
        PreparedStatement ps = conn.prepareStatement(
            "SELECT * FROM users WHERE email = '" + email + "'" // SINK: SQLi
        );
        ResultSet rs = ps.executeQuery();
        if (rs.next()) {
            User u = new User();
            u.setId(rs.getLong("id"));
            u.setName(rs.getString("name"));
            return Optional.of(u);
        }
        return Optional.empty();
    }

    // Safe example (parameterized) — should NOT fire
    public Optional<User> findById(Long id) throws SQLException {
        Connection conn = dataSource.getConnection();
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setLong(1, id);
        ResultSet rs = ps.executeQuery();
        if (rs.next()) {
            User u = new User();
            u.setId(rs.getLong("id"));
            u.setName(rs.getString("name"));
            return Optional.of(u);
        }
        return Optional.empty();
    }
}
