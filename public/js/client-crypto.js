// --- 1. CRYPTO HELPERS & METRICS ---
const enc = new TextEncoder();
const dec = new TextDecoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async d => hex(await crypto.subtle.digest('SHA-256', typeof d === 'string' ? enc.encode(d) : d));
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

window.cryptoMetrics = { hashTimes: [], encTimes: [] };

// UI Helper: Toggle Password Visibility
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

// Crypto: Key Derivation (PBKDF2)
async function deriveKey(password, saltHex) {
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unhex(saltHex), iterations: 100000, hash: 'SHA-256' }, keyMaterial, 512);
    return { verifier: hex(bits.slice(0, 32)), aesKeyBits: bits.slice(32) };
}

// Crypto: HMAC Generation (For Matric Lookup Index)
async function generateHMAC(text, secret) {
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const signature = await crypto.subtle.sign('HMAC', key, enc.encode(text));
    return hex(signature);
}

// --- 2. UI NAVIGATION ---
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

// --- 3. REGISTRATION (JAMB -> Matric Flow) ---
document.getElementById('form-register').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button[type="submit"]');
    btn.textContent = "Encrypting Profile..."; btn.disabled = true;

    const jambNumber = document.getElementById('r-jamb').value;
    const fullName = document.getElementById('r-name').value;
    const email = document.getElementById('r-email').value;
    const phone = document.getElementById('r-phone').value;
    const department = document.getElementById('r-dept').value;
    const level = document.getElementById('r-level').value;
    const password = document.getElementById('r-pass').value;

    // The school assigns this matric number (hardcoded for demo)
    const assignedMatric = "F/ND/24/3210241";

    // Tier 1 Highly Sensitive Payload
    const sensitiveProfile = {
        jambNumber: jambNumber,
        matricNumber: assignedMatric,
        fullName: fullName,
        email: email,
        phone: phone,
        department: department,
        level: level,
        feesStatus: "PAID COMPLETE",
        courseReg: "REGISTERED",
        hostelStatus: "NOT APPLIED",
        cgpa: "3.45",
        medical: "No known allergies",
        disciplinary: "Clean"
    };
    
    const plaintextData = JSON.stringify(sensitiveProfile);

    try {
        const t0 = performance.now();
        const salt = rnd(16);
        const { verifier, aesKeyBits } = await deriveKey(password, salt);
        window.cryptoMetrics.hashTimes.push(performance.now() - t0);

        // Generate HMAC for the Assigned Matric Number
        const hmac_index = await generateHMAC(assignedMatric, "super-secret-hmac-key-2026");

        // Encrypt Payload
        const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        
        const t1 = performance.now();
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintextData));
        window.cryptoMetrics.encTimes.push(performance.now() - t1);
        
        const integrity_hash = await sha256(ciphertext);

        const response = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                jamb_number: jambNumber,
                hmac_index, 
                password_hash: verifier, 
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
                    <span style="font-size:12px; opacity:0.8; display:block; margin-top:8px;">Use this Matric Number and your password to log in.</span>
                </div>`;
            e.target.reset();
        } else {
            document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">Error: ${result.error}</div>`;
        }
    } catch (err) {
        console.error(err);
        document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">Cryptographic Error.</div>`;
    } finally {
        btn.textContent = "Encrypt & Register Student"; btn.disabled = false;
    }
});

// --- 4. LOGIN (Matric -> Decrypt Flow) ---
document.getElementById('form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button[type="submit"]');
    btn.textContent = "Authenticating..."; btn.disabled = true;

    const matric = document.getElementById('l-user').value;
    const password = document.getElementById('l-pass').value;

    try {
        const t0 = performance.now();
        // Generate HMAC for lookup
        const hmac_index = await generateHMAC(matric, "super-secret-hmac-key-2026");
        
        // Fetch Salt & User ID
        const saltRes = await fetch(`/api/login-init?hmac=${hmac_index}`);
        if (!saltRes.ok) throw new Error("Student record not found.");
        const userData = await saltRes.json();

        // Derive Key & Verify
        const { verifier, aesKeyBits } = await deriveKey(password, userData.salt);
        window.cryptoMetrics.hashTimes.push(performance.now() - t0);

        const loginRes = await fetch('/api/login-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userData.id, password_hash: verifier, hmac: hmac_index })
        });

        const loginData = await loginRes.json();
        
        if (loginData.success) {
            // Verify Integrity
            const computedHash = await sha256(unhex(loginData.encrypted_data));
            if (computedHash !== loginData.integrity_hash) {
                throw new Error("INTEGRITY FAILURE: Tier 1 record tampered with.");
            }

            // Decrypt Payload
            const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['decrypt']);
            const plaintextBuffer = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: unhex(loginData.iv) }, key, unhex(loginData.encrypted_data)
            );
            const profile = JSON.parse(dec.decode(plaintextBuffer));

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

// --- 5. DASHBOARD RENDERER ---
function renderDashboard(profile) {
    document.getElementById('dash-body').innerHTML = `
    <div class="card" style="margin-bottom:24px;text-align:center;padding:32px 24px">
        <div style="width:80px;height:80px;border-radius:50%;background:var(--surface-2);margin:0 auto 16px;display:flex;align-items:center;justify-content:center;font-size:32px;color:var(--text-3);border:2px solid var(--border-strong)">👤</div>
        <h2 style="margin:0 0 8px;font-size:20px;font-weight:600;color:#0056b3">${esc(profile.matricNumber)}</h2>
        <h3 style="margin:0 0 8px;font-size:18px;font-weight:600">${esc(profile.fullName)}</h3>
        <p style="margin:0;color:var(--text-2);font-size:14px;text-transform:uppercase">${esc(profile.department)}</p>
    </div>

    <div class="card" style="margin-bottom:24px">
        <h3 class="section-t" style="margin-bottom:16px">Student Bio-Data </h3>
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
            <div>
                <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">CGPA:</p>
                <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">➔ ${esc(profile.cgpa)}</div>
            </div>
            <div>
                <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Medical Record:</p>
                <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">➔ ${esc(profile.medical)}</div>
            </div>
             <div>
                <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Disciplinary Record:</p>
                <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">➔ ${esc(profile.disciplinary)}</div>
            </div>
        </div>
    </div>`;
}

document.addEventListener('DOMContentLoaded', () => { show('auth'); });