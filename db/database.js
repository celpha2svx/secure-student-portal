const Database = require('better-sqlite3');
const path = require('path');

const dbPath = path.join(__dirname, '..', 'portal.db');
const db = new Database(dbPath);

db.pragma('foreign_keys = ON');

// We drop and recreate to apply the new decryption_key_hash column
db.exec(`
  DROP TABLE IF EXISTS records;
  DROP TABLE IF EXISTS users;
  DROP TABLE IF EXISTS audit_logs;

  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hmac_index TEXT UNIQUE NOT NULL,     -- HMAC of the Matric Number
    password_hash TEXT NOT NULL,         -- PBKDF2 Hash of the Password
    decryption_key_hash TEXT NOT NULL,   -- SHA-256 Hash of the Decryption Key
    salt TEXT NOT NULL
  );

  CREATE TABLE records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    encrypted_data TEXT NOT NULL,        -- AES-GCM Encrypted JSON Payload
    iv TEXT NOT NULL,
    integrity_hash TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifier TEXT,
    action TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

console.log("✅ Database updated: Added decryption_key_hash and cleared old data.");
module.exports = db;