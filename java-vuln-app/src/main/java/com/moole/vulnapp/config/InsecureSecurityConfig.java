package com.moole.vulnapp.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * CWE-285: Missing authorization (permitAll on sensitive endpoints)
 * CWE-614: Sensitive cookie without Secure flag
 * CWE-319: Cleartext transmission
 */
@Configuration
@EnableWebSecurity
public class InsecureSecurityConfig {

    // CWE-285: All endpoints permitted without authentication
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable()) // CSRF protection disabled
            .authorizeHttpRequests(auth -> auth
                .anyRequest().permitAll() // SINK: no authorization (CWE-285)
            );
        return http.build();
    }
}
