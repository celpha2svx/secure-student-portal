const Database = require('better-sqlite3');
const path = require('path');

const dbPath = path.join(__dirname, '..', 'portal.db');
const db = new Database(dbPath);

db.pragma('foreign_keys = ON');

// We recreate the tables to ensure the Zero-Knowledge schema is clean
db.exec(`
  DROP TABLE IF EXISTS records;
  DROP TABLE IF EXISTS users;
  DROP TABLE IF EXISTS audit_logs;

  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hmac_index TEXT UNIQUE NOT NULL,     -- Hashed Matric Number (for lookup)
    password_hash TEXT NOT NULL,         -- Hashed Password (Tier 2)
    salt TEXT NOT NULL
  );

  CREATE TABLE records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    encrypted_data TEXT NOT NULL,        -- AES-GCM Encrypted JSON Payload (Tier 1)
    iv TEXT NOT NULL,
    integrity_hash TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifier TEXT,                     -- HMAC or JAMB number
    action TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

console.log("✅ Zero-Knowledge Database schema recreated successfully.");
module.exports = db;