package com.moole.vulnapp.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.*;
import java.nio.file.*;

/**
 * CWE-434: Unrestricted File Upload
 * CWE-22: Path Traversal via uploaded filename
 */
@RestController
@RequestMapping("/api/upload")
public class FileUploadController {

    private static final String UPLOAD_DIR = "/var/uploads/";

    // CWE-434: No file type validation — any file including .jsp/.exe accepted
    @PostMapping
    public ResponseEntity<String> upload(@RequestParam("file") MultipartFile file) throws IOException {
        String filename = file.getOriginalFilename(); // SOURCE: user-controlled filename
        // No extension check, no MIME type validation
        Path dest = Paths.get(UPLOAD_DIR + filename); // SINK: path traversal (CWE-22)
        Files.write(dest, file.getBytes()); // SINK: unrestricted write (CWE-434)
        return ResponseEntity.ok("Uploaded: " + filename);
    }

    // CWE-434: Script file upload — no content-type guard
    @PostMapping("/avatar")
    public ResponseEntity<String> uploadAvatar(
            @RequestParam("file") MultipartFile file,
            @RequestParam String userId) throws IOException {
        String originalName = file.getOriginalFilename();
        // Attacker can upload avatar.php or avatar.jsp
        String savePath = UPLOAD_DIR + "avatars/" + userId + "_" + originalName;
        Files.write(Path.of(savePath), file.getBytes()); // SINK: CWE-434
        return ResponseEntity.ok("Avatar saved");
    }
}
