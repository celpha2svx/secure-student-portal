// --- 1. CRYPTO HELPERS & METRICS ---
const enc = new TextEncoder();
const dec = new TextDecoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async d => hex(await crypto.subtle.digest('SHA-256', typeof d === 'string' ? enc.encode(d) : d));
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

// State for the current session
let currentSession = null;
let decryptedProfile = null;

function togglePassword(inputId, iconId) {
    const input = document.getElementById(inputId);
    const icon = document.getElementById(iconId);
    if (input.type === 'password') {
        input.type = 'text';
        icon.style.opacity = '0.5';
    } else {
        input.type = 'password';
        icon.style.opacity = '1';
    }
}

async function deriveKey(password, saltHex) {
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unhex(saltHex), iterations: 100000, hash: 'SHA-256' }, keyMaterial, 512);
    return { verifier: hex(bits.slice(0, 32)), aesKeyBits: bits.slice(32) };
}

async function generateHMAC(text, secret) {
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const signature = await crypto.subtle.sign('HMAC', key, enc.encode(text));
    return hex(signature);
}

function show(id) {
    document.querySelectorAll('.screen').forEach(s => s.classList.toggle('active', s.id === id));
    document.querySelectorAll('[data-go]').forEach(b => b.classList.toggle('on', b.dataset.go === id));
    window.scrollTo(0, 0);
    if (id === 'db' && typeof loadDatabaseExplorer === 'function') loadDatabaseExplorer();
    if (id === 'perf' && typeof loadAuditAndPerformance === 'function') loadAuditAndPerformance();
}

document.addEventListener('click', e => {
    const go = e.target.closest('[data-go]');
    if (go) { show(go.dataset.go); return; }
    const tab = e.target.closest('[data-tab]');
    if (tab) {
        document.querySelectorAll('.tab').forEach(t => t.classList.toggle('on', t.dataset.tab === tab.dataset.tab));
        document.getElementById('form-register').hidden = tab.dataset.tab !== 'register';
        document.getElementById('form-login').hidden = tab.dataset.tab !== 'login';
        return;
    }
});

// --- 3. REGISTRATION (Option B: Fetch Matric First) ---
document.getElementById('form-register').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button[type="submit"]');
    btn.textContent = "Generating Matric & Encrypting..."; btn.disabled = true;

    const jambNumber = document.getElementById('r-jamb').value;
    const password = document.getElementById('r-pass').value;

    try {
        // STEP 1: Ask the server for a new Matric Number
        const matricRes = await fetch('/api/generate-matric');
        if (!matricRes.ok) throw new Error("Failed to generate Matric Number.");
        const matricData = await matricRes.json();
        const assignedMatric = matricData.matric_number;

        // STEP 2: Generate Decryption Key and Hash it
        const decryptionKey = rnd(32); 
        const decryption_key_hash = await sha256(decryptionKey);

        // STEP 3: Build Payload using the new Matric
        const sensitiveProfile = {
            matricNumber: assignedMatric,
            fullName: document.getElementById('r-name').value,
            email: document.getElementById('r-email').value,
            phone: document.getElementById('r-phone').value,
            department: document.getElementById('r-dept').value,
            level: document.getElementById('r-level').value,
            feesStatus: "PAID COMPLETE",
            cgpa: "3.45",
            medical: "No known allergies",
            disciplinary: "Clean"
        };
        const plaintextData = JSON.stringify(sensitiveProfile);

        // STEP 4: Encrypt and Hash
        const salt = rnd(16);
        const { verifier, aesKeyBits } = await deriveKey(password, salt);

        // Use the newly assigned Matric to generate the HMAC
        const hmac_index = await generateHMAC(assignedMatric, "super-secret-hmac-key-2026");

        const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintextData));
        const integrity_hash = await sha256(ciphertext);

        // STEP 5: Send to Server
        const response = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                jamb_number: jambNumber,
                assigned_matric: assignedMatric,
                hmac_index, 
                password_hash: verifier, 
                decryption_key_hash, 
                salt,
                encrypted_data: hex(ciphertext), 
                iv: hex(iv), 
                integrity_hash
            })
        });

        const result = await response.json();
        
        if (result.success) {
            document.getElementById('auth-result').innerHTML = `
                <div class="msg ok" style="margin-top:20px; font-size:15px;">
                    <b>✓ Registration Successful.</b><br>
                    Your Matriculation Number is: <span style="font-family:var(--mono); background:rgba(0,0,0,0.2); padding:4px 8px; border-radius:4px; color:#fff;">${result.matric_number}</span><br>
                    <div style="margin-top:12px; padding:12px; background:rgba(255,165,0,0.1); border:1px solid rgba(255,165,0,0.5); border-radius:8px;">
                        <span style="color:#ffaa00; font-weight:bold;">⚠️ IMPORTANT: Save this Decryption Key!</span><br>
                        <span style="font-family:var(--mono); color:#fff; font-size:14px; word-break:break-all; display:block; margin-top:4px;">${decryptionKey}</span>
                    </div>
                    <span style="font-size:12px; opacity:0.8; display:block; margin-top:8px;">You will need this key to view your grades and download documents.</span>
                </div>`;
            e.target.reset();
        } else {
            document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">Error: ${result.error}</div>`;
        }
    } catch (err) {
        console.error(err);
        document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">${err.message}</div>`;
    } finally {
        btn.textContent = "Encrypt & Register Student"; btn.disabled = false;
    }
});

// --- 4. LOGIN ---
document.getElementById('form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button[type="submit"]');
    btn.textContent = "Authenticating..."; btn.disabled = true;

    const matric = document.getElementById('l-user').value;
    const password = document.getElementById('l-pass').value;

    try {
        const hmac_index = await generateHMAC(matric, "super-secret-hmac-key-2026");
        const saltRes = await fetch(`/api/login-init?hmac=${hmac_index}`);
        
        if (!saltRes.ok) throw new Error("Student record not found.");
        const userData = await saltRes.json();

        const { verifier, aesKeyBits } = await deriveKey(password, userData.salt);
        
        const loginRes = await fetch('/api/login-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userData.id, password_hash: verifier, hmac: hmac_index })
        });

        const loginData = await loginRes.json();
        
        if (loginData.success) {
            const computedHash = await sha256(unhex(loginData.encrypted_data));
            if (computedHash !== loginData.integrity_hash) {
                throw new Error("INTEGRITY FAILURE: Tier 1 record tampered with.");
            }

            const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['decrypt']);
            const plaintextBuffer = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: unhex(loginData.iv) }, key, unhex(loginData.encrypted_data)
            );
            const profile = JSON.parse(dec.decode(plaintextBuffer));

            currentSession = { user_id: userData.id, hmac: hmac_index };
            decryptedProfile = profile;

            renderDashboard(profile);
            show('dash');
            e.target.reset();
        } else {
            document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">[!] Authentication rejected. Hash mismatch.</div>`;
        }
    } catch (err) {
        document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">${err.message}</div>`;
    } finally {
        btn.textContent = "Authenticate & Decrypt"; btn.disabled = false;
    }
});

// --- 5. DASHBOARD & SECURE ACTIONS ---
function renderDashboard(profile) {
    document.getElementById('dash-body').innerHTML = `
    <div class="card" style="margin-bottom:24px;text-align:center;padding:32px 24px">
        <div style="width:80px;height:80px;border-radius:50%;background:var(--surface-2);margin:0 auto 16px;display:flex;align-items:center;justify-content:center;font-size:32px;color:var(--text-3);border:2px solid var(--border-strong)">👤</div>
        <h2 style="margin:0 0 8px;font-size:20px;font-weight:600;color:#0056b3">${esc(profile.matricNumber)}</h2>
        <h3 style="margin:0 0 8px;font-size:18px;font-weight:600">${esc(profile.fullName)}</h3>
        <p style="margin:0;color:var(--text-2);font-size:14px;text-transform:uppercase">${esc(profile.department)}</p>
    </div>

    <div class="card" style="margin-bottom:24px">
        <h3 class="section-t" style="margin-bottom:16px">Student Bio-Data</h3>
        <div style="display:grid;gap:12px; font-size:14px;">
            <div style="display:flex; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:8px;"><span style="color:var(--text-2);">Email:</span> <span>${esc(profile.email)}</span></div>
            <div style="display:flex; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:8px;"><span style="color:var(--text-2);">Phone:</span> <span>${esc(profile.phone)}</span></div>
            <div style="display:flex; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:8px;"><span style="color:var(--text-2);">Level:</span> <span style="font-weight:600;text-transform:uppercase">${esc(profile.level)}</span></div>
        </div>
    </div>

    <div class="card" style="margin-bottom:24px">
        <h3 class="section-t" style="margin-bottom:16px;color:var(--ok);">Clearance Status</h3>
        <div style="display:grid;gap:16px">
            <div>
                <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">School Fees:</p>
                <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">➔ ${esc(profile.feesStatus)}</div>
            </div>
        </div>
    </div>

    <!-- SECURE ACTIONS -->
    <div class="card" style="margin-bottom:24px; border-color:var(--accent);">
        <h3 class="section-t" style="margin-bottom:16px; color:var(--accent);">🔒 Secure Actions (Decryption Key Required)</h3>
        <p style="font-size:13px; color:var(--text-2); margin-bottom:16px;">Enter your Decryption Key to view your CGPA or download your transcript.</p>
        <div style="display:flex; gap:10px; flex-wrap:wrap;">
            <button class="btn primary" style="width:auto; margin:0;" onclick="promptDecryptionKey('view_grades')">View Grades (CGPA)</button>
            <button class="btn" style="width:auto; margin:0;" onclick="promptDecryptionKey('download_doc')">Download Transcript</button>
        </div>
        <div id="secure-action-result" style="margin-top:16px;"></div>
    </div>

    <!-- CHANGE PASSWORD -->
    <div class="card" style="margin-bottom:24px;">
        <h3 class="section-t" style="margin-bottom:16px; color:var(--text-2);">Change Password</h3>
        <form id="form-change-pass" style="display:flex; gap:10px; flex-wrap:wrap; align-items:flex-end;">
            <div style="flex:1; min-width:150px;">
                <label style="margin-top:0;">Current Password</label>
                <input type="password" id="cp-old" required style="margin-top:4px;">
            </div>
            <div style="flex:1; min-width:150px;">
                <label style="margin-top:0;">New Password</label>
                <input type="password" id="cp-new" required style="margin-top:4px;">
            </div>
            <button type="submit" class="btn primary" style="width:auto; margin:0;">Update Password</button>
        </form>
        <div id="cp-result" style="margin-top:16px;"></div>
    </div>`;
    
    document.getElementById('form-change-pass').addEventListener('submit', handleChangePassword);
}

// --- 6. SECURE ACTIONS & PASSWORD CHANGE LOGIC ---
async function promptDecryptionKey(action) {
    const key = prompt("Enter your 64-character Decryption Key to unlock this action:");
    if (!key) return;
    
    const resultDiv = document.getElementById('secure-action-result');
    resultDiv.innerHTML = `<div class="msg" style="margin-top:10px;">Verifying key...</div>`;
    
    try {
        const keyHash = await sha256(key.trim());
        const res = await fetch('/api/verify-key', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: currentSession.user_id, decryption_key_hash: keyHash })
        });
        
        const data = await res.json();
        
        if (data.success) {
            if (action === 'view_grades') {
                resultDiv.innerHTML = `<div class="msg ok" style="margin-top:10px;">
                    <b>✓ Key Verified. Grades Unlocked.</b><br>
                    <span style="font-size:18px; font-weight:bold; color:var(--ok);">CGPA: ${esc(decryptedProfile.cgpa)}</span>
                </div>`;
            } else if (action === 'download_doc') {
                resultDiv.innerHTML = `<div class="msg ok" style="margin-top:10px;">
                    <b>✓ Key Verified. Downloading Transcript...</b><br>
                    <span style="font-size:12px; opacity:0.8;">(Simulated download of encrypted document)</span>
                </div>`;
            }
        } else {
            resultDiv.innerHTML = `<div class="msg bad" style="margin-top:10px;">[!] Invalid Decryption Key.</div>`;
        }
    } catch (err) {
        resultDiv.innerHTML = `<div class="msg bad" style="margin-top:10px;">Error: ${err.message}</div>`;
    }
}

async function handleChangePassword(e) {
    e.preventDefault();
    const oldPass = document.getElementById('cp-old').value;
    const newPass = document.getElementById('cp-new').value;
    const resultDiv = document.getElementById('cp-result');
    
    resultDiv.innerHTML = `<div class="msg" style="margin-top:10px;">Re-encrypting data...</div>`;
    
    try {
        // 1. Verify Old Password by re-deriving the hash from the stored salt
        const oldSaltRes = await fetch(`/api/login-init?hmac=${currentSession.hmac}`);
        const userData = await oldSaltRes.json();
        
        const { verifier: oldVerifier } = await deriveKey(oldPass, userData.salt);
        
        if (oldVerifier !== userData.password_hash) {
             throw new Error("Current password is incorrect.");
        }

        // 2. Generate New Key and Encrypt Payload
        const newSalt = rnd(16);
        const { verifier: newVerifier, aesKeyBits: newAesKeyBits } = await deriveKey(newPass, newSalt);
        
        const key = await crypto.subtle.importKey('raw', newAesKeyBits, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(decryptedProfile)));
        const integrity_hash = await sha256(ciphertext);

        // 3. Send New Data to Server
        const res = await fetch('/api/update-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                user_id: currentSession.user_id,
                old_password_hash: oldVerifier,
                new_password_hash: newVerifier,
                new_salt: newSalt,
                new_encrypted_data: hex(ciphertext),
                new_iv: hex(iv),
                new_integrity_hash: integrity_hash
            })
        });
        
        const data = await res.json();
        if (data.success) {
            resultDiv.innerHTML = `<div class="msg ok" style="margin-top:10px;">✓ Password changed successfully. Your data has been re-encrypted.</div>`;
            document.getElementById('cp-old').value = '';
            document.getElementById('cp-new').value = '';
        } else {
            throw new Error(data.error);
        }
    } catch (err) {
        resultDiv.innerHTML = `<div class="msg bad" style="margin-top:10px;">[!] ${err.message}</div>`;
    }
}

document.addEventListener('DOMContentLoaded', () => { show('auth'); });