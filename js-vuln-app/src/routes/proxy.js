// CWE-918: Server-Side Request Forgery (SSRF)
const express = require('express');
const http = require('http');
const https = require('https');
const axios = require('axios');
const fetch = require('node-fetch');

const router = express.Router();

// CWE-918: SSRF via user-controlled URL passed to http.get
router.get('/fetch', (req, res) => {
  const url = req.query.url; // SOURCE
  http.get(url, (response) => { // SINK: SSRF
    let data = '';
    response.on('data', chunk => data += chunk);
    response.on('end', () => res.send(data));
  });
});

// CWE-918: SSRF via axios
router.post('/proxy', async (req, res) => {
  const target = req.body.target; // SOURCE
  try {
    const response = await axios.get(target); // SINK: SSRF
    res.json(response.data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// CWE-918: SSRF via fetch with user-controlled URL
router.get('/webhook', async (req, res) => {
  const callbackUrl = req.query.callback; // SOURCE
  const result = await fetch(callbackUrl); // SINK: SSRF
  const text = await result.text();
  res.send(text);
});

// CWE-918: SSRF — internal metadata endpoint reachable
router.get('/metadata', async (req, res) => {
  const service = req.query.service; // SOURCE
  // Attacker can reach http://169.254.169.254/latest/meta-data/
  const url = `http://${service}/api/health`; // SINK: SSRF
  const result = await fetch(url);
  res.json(await result.json());
});

module.exports = router;
