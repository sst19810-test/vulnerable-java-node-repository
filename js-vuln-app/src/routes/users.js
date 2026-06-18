// CWE-89: SQL Injection
// CWE-78: OS Command Injection
const express = require('express');
const mysql = require('mysql2');
const { exec } = require('child_process');

const router = express.Router();

const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: 'root123',   // CWE-798: hardcoded credential
  database: 'app'
});

// CWE-89: Direct string interpolation into SQL query
router.get('/users', (req, res) => {
  const name = req.query.name; // SOURCE
  const query = `SELECT * FROM users WHERE name = '${name}'`; // SINK: SQLi
  db.query(query, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});

// CWE-89: SQLi via POST body
router.post('/login', (req, res) => {
  const { username, password } = req.body; // SOURCE
  const sql = "SELECT * FROM users WHERE username='" + username +
              "' AND password='" + password + "'"; // SINK: SQLi
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ authenticated: results.length > 0 });
  });
});

// CWE-78: OS Command injection
router.get('/ping', (req, res) => {
  const host = req.query.host; // SOURCE
  exec(`ping -c 1 ${host}`, (err, stdout) => { // SINK: command injection
    res.send(stdout);
  });
});

// CWE-78: Command injection via template string
router.post('/convert', (req, res) => {
  const filename = req.body.filename; // SOURCE
  exec('convert ' + filename + ' output.png', (err, stdout) => { // SINK: command injection
    res.send({ result: stdout });
  });
});

module.exports = router;
