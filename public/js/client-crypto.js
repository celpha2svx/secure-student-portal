// --- 1. CRYPTO HELPERS & METRICS ---
const enc = new TextEncoder();
const dec = new TextDecoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async d => hex(await crypto.subtle.digest('SHA-256', typeof d === 'string' ? enc.encode(d) : d));
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

window.cryptoMetrics = { hashTimes: [], encTimes: [] };

async function deriveKey(password, saltHex) {
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unhex(saltHex), iterations: 100000, hash: 'SHA-256' }, keyMaterial, 512);
    return { verifier: hex(bits.slice(0, 32)), aesKeyBits: bits.slice(32) };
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

// --- 3. REGISTRATION (With Auto-Generated Realistic Data) ---
document.getElementById('form-register').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button');
    btn.textContent = "Generating & Encrypting..."; btn.disabled = true;

    const username = document.getElementById('r-user').value; // Matric Number
    const password = document.getElementById('r-pass').value;
    
    // Generate realistic student data
    const studentData = {
        fullName: "AJAYI REBECCA",
        department: "ND (COMPUTER SCIENCE) FULL TIME",
        session: "2025/2026",
        semester: "SECOND SEMESTER",
        level: "ND 2",
        feesStatus: "PAID COMPLETE",
        courseReg: "REGISTERED",
        hostelStatus: "NOT APPLIED"
    };
    
    // We encrypt the entire JSON object
    const plaintextData = JSON.stringify(studentData);

    try {
        const t0 = performance.now();
        const salt = rnd(16);
        const { verifier, aesKeyBits } = await deriveKey(password, salt);
        window.cryptoMetrics.hashTimes.push(performance.now() - t0);

        const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        
        const t1 = performance.now();
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintextData));
        window.cryptoMetrics.encTimes.push(performance.now() - t1);
        
        const integrity_hash = await sha256(ciphertext);

        const response = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password_hash: verifier, salt, encrypted_data: hex(ciphertext), iv: hex(iv), integrity_hash })
        });

        const result = await response.json();
        
        if (result.success) {
            document.getElementById('auth-result').innerHTML = `
                <div class="msg ok" style="margin-top:20px">
                    <b>✓ Registration Successful.</b> Student profile generated and fully encrypted.
                </div>`;
            e.target.reset();
        } else {
            document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">Error: ${result.error}</div>`;
        }
    } catch (err) {
        console.error(err);
        document.getElementById('auth-result').innerHTML = `<div class="msg bad" style="margin-top:20px">Cryptographic Error.</div>`;
    } finally {
        btn.textContent = "Encrypt & Store Record"; btn.disabled = false;
    }
});

// --- 4. LOGIN & DECRYPTION ---
document.getElementById('form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button');
    btn.textContent = "Authenticating..."; btn.disabled = true;

    const username = document.getElementById('l-user').value;
    const password = document.getElementById('l-pass').value;

    try {
        const t0 = performance.now();
        const saltRes = await fetch(`/api/salt/${username}`);
        if (!saltRes.ok) throw new Error("User not found.");
        const { salt } = await saltRes.json();

        const { verifier, aesKeyBits } = await deriveKey(password, salt);
        window.cryptoMetrics.hashTimes.push(performance.now() - t0);

        const loginRes = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password_hash: verifier })
        });

        const loginData = await loginRes.json();
        
        if (loginData.success) {
            const computedHash = await sha256(unhex(loginData.encrypted_data));
            if (computedHash !== loginData.integrity_hash) {
                throw new Error("INTEGRITY FAILURE: The database record has been tampered with. Decryption refused.");
            }

            const key = await crypto.subtle.importKey('raw', aesKeyBits, { name: 'AES-GCM' }, false, ['decrypt']);
            const plaintextBuffer = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: unhex(loginData.iv) }, key, unhex(loginData.encrypted_data)
            );
            
            // Decode the JSON object
            const studentData = JSON.parse(dec.decode(plaintextBuffer));

            // Render the new YABATECH-style Dashboard
            document.getElementById('dash-body').innerHTML = `
            <!-- Profile Header -->
            <div class="card" style="margin-bottom:24px;text-align:center;padding:32px 24px">
                <div style="width:80px;height:80px;border-radius:50%;background:var(--surface-2);margin:0 auto 16px;display:flex;align-items:center;justify-content:center;font-size:32px;color:var(--text-3);border:2px solid var(--border-strong)">
                    👤
                </div>
                <h2 style="margin:0 0 8px;font-size:20px;font-weight:600;color:#0056b3">${esc(username)}</h2>
                <h3 style="margin:0 0 8px;font-size:18px;font-weight:600">${esc(studentData.fullName)}</h3>
                <p style="margin:0;color:var(--text-2);font-size:14px;text-transform:uppercase">${esc(studentData.department)}</p>
            </div>

            <!-- Session & Level -->
            <div class="card" style="margin-bottom:24px">
                <div style="display:grid;gap:20px">
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Academic session:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:18px;font-weight:600">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.session)}
                        </div>
                    </div>
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Current semester:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:18px;font-weight:600;text-transform:uppercase">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.semester)}
                        </div>
                    </div>
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Current level:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:18px;font-weight:600;text-transform:uppercase">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.level)}
                        </div>
                    </div>
                </div>
            </div>

            <!-- Sensitive Statuses -->
            <div class="card" style="margin-bottom:24px">
                <h3 class="section-t" style="margin-bottom:16px">Cryptographic Statuses</h3>
                <div style="display:grid;gap:16px">
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">School fees status:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.feesStatus)}
                        </div>
                    </div>
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Course registration status:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--ok)">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.courseReg)}
                        </div>
                    </div>
                    <div>
                        <p style="margin:0 0 4px;color:var(--text-2);font-size:13px">Hostel Status:</p>
                        <div style="display:flex;align-items:center;gap:8px;font-size:16px;font-weight:600;color:var(--text-2)">
                            <span style="color:#00a8cc">➔</span> ${esc(studentData.hostelStatus)}
                        </div>
                    </div>
                </div>
            </div>

            <!-- Green Alert Box -->
            <div class="msg ok" style="display:flex;align-items:flex-start;gap:12px;background:rgba(16,185,129,0.1);border-color:rgba(16,185,129,0.3);color:var(--ok)">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="margin-top:2px;flex-shrink:0"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
                <div>
                    <div style="font-weight:600;margin-bottom:4px">Clearance Verified</div>
                    <div style="font-size:13px;opacity:0.9">You have completed your school fees payment. Please proceed to register your courses for this semester if you have not.</div>
                </div>
            </div>`;
            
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

document.addEventListener('DOMContentLoaded', () => { show('auth'); });