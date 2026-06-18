package com.moole.vulnapp.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.util.Base64;
import java.util.Random;

/**
 * CWE-326: Inadequate Encryption Strength (weak key sizes)
 * CWE-327: Use of Broken/Risky Cryptographic Algorithm
 * CWE-330: Use of Insufficiently Random Values
 * CWE-798: Hardcoded Credentials
 */
@RestController
@RequestMapping("/api/crypto")
public class CryptoController {

    // CWE-798: Hardcoded secret key
    private static final String SECRET_KEY = "MySuperSecretKey1234";
    private static final String DB_PASSWORD = "admin123";

    // CWE-327: MD5 is cryptographically broken
    @PostMapping("/hash")
    public ResponseEntity<String> hashPassword(@RequestParam String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // SINK: broken algo
        byte[] hash = md.digest(password.getBytes());
        return ResponseEntity.ok(Base64.getEncoder().encodeToString(hash));
    }

    // CWE-326: RSA key size 512 is inadequate (minimum recommended: 2048)
    @PostMapping("/genkey")
    public ResponseEntity<String> generateKey() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(512); // SINK: inadequate key size (CWE-326)
        KeyPair kp = gen.generateKeyPair();
        return ResponseEntity.ok("key generated");
    }

    // CWE-327: DES is broken
    @PostMapping("/encrypt")
    public ResponseEntity<String> encrypt(@RequestParam String data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding"); // SINK: broken algo
        SecretKey key = KeyGenerator.getInstance("DES").generateKey();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] encrypted = cipher.doFinal(data.getBytes());
        return ResponseEntity.ok(Base64.getEncoder().encodeToString(encrypted));
    }

    // CWE-330: java.util.Random is not cryptographically secure
    @GetMapping("/token")
    public ResponseEntity<String> generateToken() {
        Random random = new Random(); // SINK: not cryptographically secure
        long token = random.nextLong();
        return ResponseEntity.ok(String.valueOf(token));
    }

    // CWE-326: AES-128 acceptable but ECB mode is insecure (bonus finding)
    @PostMapping("/aes-ecb")
    public ResponseEntity<String> encryptECB(@RequestParam String data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // SINK: ECB mode
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        cipher.init(Cipher.ENCRYPT_MODE, kg.generateKey());
        return ResponseEntity.ok(Base64.getEncoder().encodeToString(cipher.doFinal(data.getBytes())));
    }
}
