const express = require('express');
const router = express.Router();
const db = require('../db/database');

// 1. GENERATE RANDOM MATRIC NUMBER (Called by client before registration)
router.get('/generate-matric', (req, res) => {
    try {
        // Generate a realistic YABATECH-style matric number
        const randomDigits = Math.floor(100000 + Math.random() * 900000);
        const year = new Date().getFullYear().toString().slice(-2);
        const assignedMatric = `F/ND/${year}/${randomDigits}`;

        res.json({ matric_number: assignedMatric });
    } catch (err) {
        res.status(500).json({ error: 'Error generating matric number.' });
    }
});

// 2. REGISTER (Receives the assigned Matric and HMAC)
router.post('/register', (req, res) => {
    const { jamb_number, assigned_matric, hmac_index, password_hash, decryption_key_hash, salt, encrypted_data, iv, integrity_hash } = req.body;

    try {
        if (db.prepare('SELECT id FROM users WHERE hmac_index = ?').get(hmac_index)) {
            return res.status(400).json({ error: 'Student record already exists.' });
        }

        // Insert blind user record (Including the Decryption Key Hash)
        const insertUser = db.prepare('INSERT INTO users (hmac_index, password_hash, decryption_key_hash, salt) VALUES (?, ?, ?, ?)');
        const userResult = insertUser.run(hmac_index, password_hash, decryption_key_hash, salt);
        const userId = userResult.lastInsertRowid;

        // Insert fully encrypted student payload
        const insertRecord = db.prepare('INSERT INTO records (user_id, encrypted_data, iv, integrity_hash) VALUES (?, ?, ?, ?)');
        insertRecord.run(userId, encrypted_data, iv, integrity_hash);

        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(jamb_number, 'REGISTRATION_SUCCESS');

        res.status(201).json({ 
            success: true, 
            matric_number: assigned_matric 
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error during registration.' });
    }
});

// 3. LOGIN INIT (Find user by Matric HMAC)
router.get('/login-init', (req, res) => {
    const { hmac } = req.query;
    try {
        const user = db.prepare('SELECT id, salt, password_hash FROM users WHERE hmac_index = ?').get(hmac);
        if (!user) {
            db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(hmac || 'UNKNOWN', 'AUTH_FAILED_NO_USER');
            return res.status(404).json({ error: 'Student record not found.' });
        }
        res.json(user);
    } catch (err) {
        res.status(500).json({ error: 'Database error during initialization.' });
    }
});

// 4. LOGIN VERIFY (Check Hash and Return Encrypted Payload)
router.post('/login-verify', (req, res) => {
    const { user_id, password_hash, hmac } = req.body;
    try {
        const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user_id);
        
        if (!user || user.password_hash !== password_hash) {
            db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(hmac || 'UNKNOWN', 'AUTH_FAILED_BAD_HASH');
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const record = db.prepare('SELECT encrypted_data, iv, integrity_hash FROM records WHERE user_id = ?').get(user_id);
        if (!record) return res.status(404).json({ error: 'No encrypted record found.' });

        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(hmac, 'AUTH_SUCCESS');

        res.json({
            success: true,
            encrypted_data: record.encrypted_data,
            iv: record.iv,
            integrity_hash: record.integrity_hash
        });
    } catch (err) {
        res.status(500).json({ error: 'Database error during verification.' });
    }
});

// 5. VERIFY DECRYPTION KEY
router.post('/verify-key', (req, res) => {
    const { user_id, decryption_key_hash } = req.body;
    try {
        const user = db.prepare('SELECT decryption_key_hash FROM users WHERE id = ?').get(user_id);
        if (!user || user.decryption_key_hash !== decryption_key_hash) {
            db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(`USER_${user_id}`, 'DECRYPTION_KEY_FAILED');
            return res.status(401).json({ error: 'Invalid Decryption Key.' });
        }
        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(`USER_${user_id}`, 'DECRYPTION_KEY_SUCCESS');
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'Database error.' });
    }
});

// 6. CHANGE PASSWORD (Re-encrypts the payload)
router.post('/update-password', (req, res) => {
    const { user_id, old_password_hash, new_password_hash, new_salt, new_encrypted_data, new_iv, new_integrity_hash } = req.body;
    try {
        const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user_id);
        
        if (!user || user.password_hash !== old_password_hash) {
            return res.status(401).json({ error: 'Current password is incorrect.' });
        }

        db.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').run(new_password_hash, new_salt, user_id);
        db.prepare('UPDATE records SET encrypted_data = ?, iv = ?, integrity_hash = ? WHERE user_id = ?')
          .run(new_encrypted_data, new_iv, new_integrity_hash, user_id);

        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(`USER_${user_id}`, 'PASSWORD_CHANGED');

        res.json({ success: true, message: 'Password and encryption keys updated successfully.' });
    } catch (err) {
        res.status(500).json({ error: 'Database error during password update.' });
    }
});

module.exports = router;