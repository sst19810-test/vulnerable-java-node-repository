package com.moole.vulnapp.controller;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * CWE-117: Log Injection
 * CWE-200: Sensitive data exposure in logs
 */
@RestController
@RequestMapping("/api/log")
public class LogController {

    private static final Logger log = LoggerFactory.getLogger(LogController.class);

    // CWE-117: Log injection — unsanitized user input written to log
    @GetMapping("/action")
    public ResponseEntity<String> logAction(
            @RequestParam String action,
            @RequestParam String userId) {
        // Attacker can inject newlines to forge log entries
        log.info("User {} performed action: {}", userId, action); // SINK: log injection (CWE-117)
        return ResponseEntity.ok("logged");
    }

    // CWE-200: Logging sensitive data (password in plaintext)
    @PostMapping("/login")
    public ResponseEntity<String> login(
            @RequestParam String username,
            @RequestParam String password) {
        log.debug("Login attempt: username={}, password={}", username, password); // SINK: CWE-200
        return ResponseEntity.ok("ok");
    }
}
