package com.moole.vulnapp.controller;

import com.moole.vulnapp.model.User;
import com.moole.vulnapp.service.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.*;
import java.sql.*;

/**
 * CWE-89: SQL Injection
 * CWE-79: XSS
 * CWE-22: Path Traversal
 */
@RestController
@RequestMapping("/api/users")
public class UserController {

    @Autowired
    private UserService userService;

    // CWE-89: SQL Injection — user input concatenated directly into query
    @GetMapping("/search")
    public ResponseEntity<?> searchUsers(@RequestParam String name, HttpServletRequest req) throws Exception {
        Connection conn = userService.getConnection();
        String query = "SELECT * FROM users WHERE name = '" + name + "'";
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query); // SINK: SQLi
        return ResponseEntity.ok("done");
    }

    // CWE-79: Reflected XSS — user input echoed into response without encoding
    @GetMapping("/greet")
    public void greet(@RequestParam String username, HttpServletResponse response) throws IOException {
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        out.println("<h1>Hello, " + username + "</h1>"); // SINK: XSS
    }

    // CWE-22: Path Traversal — user-controlled path used in file read
    @GetMapping("/file")
    public ResponseEntity<String> readFile(@RequestParam String filename) throws IOException {
        String basePath = "/var/data/";
        File file = new File(basePath + filename); // SINK: Path traversal
        BufferedReader reader = new BufferedReader(new FileReader(file));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) sb.append(line);
        reader.close();
        return ResponseEntity.ok(sb.toString());
    }

    // CWE-78: OS Command Injection
    @PostMapping("/exec")
    public ResponseEntity<String> execCommand(@RequestParam String cmd) throws IOException {
        Runtime runtime = Runtime.getRuntime();
        Process process = runtime.exec(cmd); // SINK: Command injection
        return ResponseEntity.ok("executed");
    }
}
