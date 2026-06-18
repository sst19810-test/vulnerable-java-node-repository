package com.moole.vulnapp.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.*;
import java.net.*;
import java.util.Base64;

/**
 * CWE-918: SSRF
 * CWE-502: Deserialization of Untrusted Data
 * CWE-611: XXE
 */
@RestController
@RequestMapping("/api/external")
public class ExternalController {

    // CWE-918: SSRF — user-controlled URL fetched server-side
    @GetMapping("/fetch")
    public ResponseEntity<String> fetchUrl(@RequestParam String url) throws Exception {
        URL target = new URL(url); // SOURCE
        HttpURLConnection conn = (HttpURLConnection) target.openConnection(); // SINK: SSRF
        BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) sb.append(line);
        return ResponseEntity.ok(sb.toString());
    }

    // CWE-918: SSRF via redirect
    @PostMapping("/proxy")
    public ResponseEntity<String> proxy(@RequestBody String targetUrl) throws Exception {
        URL url = new URL(targetUrl);
        InputStream is = url.openStream(); // SINK: SSRF
        return ResponseEntity.ok(new String(is.readAllBytes()));
    }

    // CWE-502: Unsafe Java deserialization
    @PostMapping("/deserialize")
    public ResponseEntity<String> deserialize(@RequestParam String data) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(data); // SOURCE
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
        Object obj = ois.readObject(); // SINK: unsafe deserialization (CWE-502)
        return ResponseEntity.ok(obj.toString());
    }

    // CWE-611: XXE via XML parsing without disabling external entities
    @PostMapping("/xml")
    public ResponseEntity<String> parseXml(@RequestBody String xmlBody) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory factory =
            javax.xml.parsers.DocumentBuilderFactory.newInstance();
        // NOT disabling external entities — vulnerable to XXE
        javax.xml.parsers.DocumentBuilder builder = factory.newDocumentBuilder(); // SINK: XXE
        org.w3c.dom.Document doc = builder.parse(
            new org.xml.sax.InputSource(new StringReader(xmlBody))
        );
        return ResponseEntity.ok(doc.getDocumentElement().getNodeName());
    }
}
