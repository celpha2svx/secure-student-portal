const express = require('express');
const router = express.Router();
const db = require('../db/database');

// 1. REGISTER (Handles JAMB -> Matric simulation and Zero-Knowledge storage)
router.post('/register', (req, res) => {
    const { jamb_number, hmac_index, password_hash, salt, encrypted_data, iv, integrity_hash } = req.body;

    try {
        // Check if the HMAC already exists (student already registered)
        if (db.prepare('SELECT id FROM users WHERE hmac_index = ?').get(hmac_index)) {
            return res.status(400).json({ error: 'Student record already exists.' });
        }

        // SIMULATE THE SCHOOL ADMINISTRATION:
        // The school takes the JAMB number and generates a Matric Number.
        // (In a real system, this would query a central registry).
        // We are hardcoding it for the demo to match the UI.
        const assignedMatric = "F/ND/24/3210241";

        // Insert blind user record (Only HMAC and Hash)
        const insertUser = db.prepare('INSERT INTO users (hmac_index, password_hash, salt) VALUES (?, ?, ?)');
        const userResult = insertUser.run(hmac_index, password_hash, salt);
        const userId = userResult.lastInsertRowid;

        // Insert fully encrypted student payload
        const insertRecord = db.prepare('INSERT INTO records (user_id, encrypted_data, iv, integrity_hash) VALUES (?, ?, ?, ?)');
        insertRecord.run(userId, encrypted_data, iv, integrity_hash);

        // Log the registration (using JAMB number for audit)
        db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(jamb_number, 'REGISTRATION_SUCCESS');

        // Send the assigned Matric Number back to the client to show the student
        res.status(201).json({ 
            success: true, 
            matric_number: assignedMatric 
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error during registration.' });
    }
});

// 2. LOGIN INIT (Find user by Matric HMAC)
router.get('/login-init', (req, res) => {
    const { hmac } = req.query;
    try {
        const user = db.prepare('SELECT id, salt FROM users WHERE hmac_index = ?').get(hmac);
        if (!user) {
            db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(hmac || 'UNKNOWN', 'AUTH_FAILED_NO_USER');
            return res.status(404).json({ error: 'Student record not found.' });
        }
        res.json(user);
    } catch (err) {
        res.status(500).json({ error: 'Database error during initialization.' });
    }
});

// 3. LOGIN VERIFY (Check Hash and Return Encrypted Payload)
router.post('/login-verify', (req, res) => {
    const { user_id, password_hash, hmac } = req.body;
    try {
        const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user_id);
        
        if (!user || user.password_hash !== password_hash) {
            db.prepare('INSERT INTO audit_logs (identifier, action) VALUES (?, ?)').run(hmac || 'UNKNOWN', 'AUTH_FAILED_BAD_HASH');
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const record = db.prepare('SELECT encrypted_data, iv, integrity_hash FROM records WHERE user_id = ?').get(user_id);
        
        if (!record) {
            return res.status(404).json({ error: 'No encrypted record found for this user.' });
        }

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

module.exports = router;