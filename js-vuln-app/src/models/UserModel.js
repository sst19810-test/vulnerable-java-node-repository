// Cross-file taint: user input processed in model layer, flows to DB
// Tests Moole's cross-file taint graph stitching (JS/TS extractor)
const mysql = require('mysql2/promise');

let pool;

async function getPool() {
  if (!pool) {
    pool = await mysql.createPool({
      host: 'localhost',
      user: 'root',
      password: 'root', // CWE-798
      database: 'app'
    });
  }
  return pool;
}

// CWE-89: Taint enters here from route layer, flows into SQL
async function findUserByInput(rawInput) {
  const conn = await (await getPool()).getConnection();
  // rawInput flows from req.query in the route without sanitization
  const [rows] = await conn.query(`SELECT * FROM users WHERE data = '${rawInput}'`); // SINK: SQLi
  conn.release();
  return rows;
}

// CWE-89: Cross-file taint — this function is called from proxy.js with user data
async function insertAuditLog(userId, action) {
  const conn = await (await getPool()).getConnection();
  const sql = "INSERT INTO audit_log (user_id, action) VALUES ('" + userId + "', '" + action + "')"; // SINK: SQLi
  await conn.query(sql);
  conn.release();
}

module.exports = { findUserByInput, insertAuditLog };
