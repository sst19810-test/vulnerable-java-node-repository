// CWE-79: Cross-Site Scripting (XSS)
// CWE-22: Path Traversal
const express = require('express');
const fs = require('fs');
const path = require('path');

const router = express.Router();

// CWE-79: Reflected XSS — user input rendered into HTML without encoding
router.get('/search', (req, res) => {
  const query = req.query.q; // SOURCE
  res.send(`<html><body><h1>Results for: ${query}</h1></body></html>`); // SINK: XSS
});

// CWE-79: XSS via innerHTML assignment in SSR context
router.get('/profile', (req, res) => {
  const username = req.query.username; // SOURCE
  const html = '<div id="profile">Welcome ' + username + '</div>'; // SINK: XSS
  res.send(html);
});

// CWE-22: Path traversal — user input joined with base path
router.get('/file', (req, res) => {
  const filename = req.query.name; // SOURCE
  const filePath = path.join('/var/app/public/', filename); // path.join doesn't prevent ../ traversal
  fs.readFile(filePath, 'utf8', (err, data) => { // SINK: path traversal
    if (err) return res.status(404).send('Not found');
    res.send(data);
  });
});

// CWE-22: Path traversal in download endpoint
router.get('/download', (req, res) => {
  const file = req.query.file; // SOURCE
  const fullPath = '/uploads/' + file; // SINK: path traversal (CWE-22)
  res.download(fullPath);
});

// Safe comparison — should NOT fire (uses allowlist)
router.get('/static', (req, res) => {
  const allowed = ['readme.txt', 'help.md'];
  const filename = req.query.name;
  if (!allowed.includes(filename)) return res.status(403).send('Forbidden');
  res.sendFile(path.join('/var/app/static/', filename));
});

module.exports = router;
