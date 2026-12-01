const express = require('express');
const router = express.Router();
const db = require('../db/database');

// 1. FETCH RAW DATABASE (For the Database Explorer and Test T05)
router.get('/db', (req, res) => {
    try {
        // Notice we only query the columns that actually exist in our Zero-Knowledge schema
        const users = db.prepare('SELECT id, hmac_index, password_hash, salt FROM users').all();
        const records = db.prepare('SELECT id, user_id, encrypted_data, iv, integrity_hash FROM records').all();
        const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50').all();
        
        res.json({ users, records, logs });
    } catch (err) {
        console.error("Database fetch error:", err);
        res.status(500).json({ error: err.message });
    }
});

// 2. TAMPER CIPHERTEXT (Active Attack - Test T06)
router.post('/tamper-ciphertext', (req, res) => {
    try {
        // Get the first user in the DB for the demo
        const user = db.prepare('SELECT id FROM users LIMIT 1').get();
        if (!user) return res.status(404).json({ error: 'No users found in database.' });

        const record = db.prepare('SELECT * FROM records WHERE user_id = ?').get(user.id);
        if (!record) return res.status(404).json({ error: 'Record not found.' });

        // Alter one random hex character in the ciphertext
        let ct = record.encrypted_data;
        const index = Math.floor(Math.random() * ct.length);
        const char = ct[index] === '0' ? '1' : '0';
        ct = ct.substring(0, index) + char + ct.substring(index + 1);

        // Save the corrupted ciphertext back to the DB
        db.prepare('UPDATE records SET encrypted_data = ? WHERE id = ?').run(ct, record.id);
        
        // Log the attack
        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run('ATTACKER', 'MALICIOUS_TAMPER_CIPHERTEXT');

        res.json({ success: true, message: 'Ciphertext tampered successfully.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 3. TAMPER HASH (Credential Attack - Test T07)
router.post('/tamper-hash', (req, res) => {
    try {
        // Get the first user in the DB for the demo
        const user = db.prepare('SELECT id FROM users LIMIT 1').get();
        if (!user) return res.status(404).json({ error: 'No users found in database.' });

        // Generate a fake 64-character hex hash
        const fakeHash = [...Array(64)].map(() => Math.floor(Math.random() * 16).toString(16)).join('');
        
        // Overwrite the real password hash
        db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(fakeHash, user.id);
        
        // Log the attack
        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run('ATTACKER', 'MALICIOUS_TAMPER_HASH');

        res.json({ success: true, message: 'Password hash tampered successfully.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 4. RESET DATABASE (For clean demonstrations)
router.post('/reset', (req, res) => {
    try {
        db.exec(`DELETE FROM users; DELETE FROM records; DELETE FROM audit_logs;`);
        res.json({ success: true, message: 'Database reset to empty state.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

module.exports = router;