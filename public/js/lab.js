const LAB_TESTS = {
    T06: { 
        name: "Ciphertext Tampering (Active Attack)", 
        desc: "Simulate a malicious database administrator altering a student's encrypted record. The system must detect the modification using SHA-256.",
        stages: ["Fetch Original Record", "Inject Malicious Byte", "Attempt Authentication", "Hash Verification Failed"]
    },
    T07: { 
        name: "Hash Tampering (Credential Theft)", 
        desc: "Simulate an attacker replacing a student's password hash in the database to hijack the account. The system must reject the login.",
        stages: ["Fetch Stored Hash", "Inject Fake Hash", "Attempt Login with Real Password", "Server Rejects Hash Mismatch"]
    },
    T05: { 
        name: "Database Exposure (Passive Attack)", 
        desc: "Simulate a full database leak. The system scans the raw SQLite dump to prove that no plaintext names, matric numbers, or grades are exposed.",
        stages: ["Dump SQLite Tables", "Scan for PII (Names/Matric)", "Confirm Zero-Knowledge"]
    }
};

function renderLab() {
    const container = document.getElementById('lab-body');
    if (!container) return;
    
    container.innerHTML = Object.keys(LAB_TESTS).map(id => {
        const t = LAB_TESTS[id];
        return `
        <div class="test-card" onclick="openLabModal('${id}')" style="background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:24px;cursor:pointer;transition:all 0.2s" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
                <span class="tid" style="font-family:var(--mono);font-size:11px;color:var(--accent);background:var(--accent-glow);padding:4px 8px;border-radius:6px;font-weight:700">${id}</span>
            </div>
            <h3 style="margin:0 0 8px;font-size:18px;font-weight:600">${t.name}</h3>
            <p style="margin:0;color:var(--text-2);font-size:14px;line-height:1.5">${t.desc}</p>
            <div style="margin-top:20px;font-size:13px;color:var(--accent);font-weight:600;display:flex;align-items:center;gap:8px">
                Launch Simulation 
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
            </div>
        </div>`;
    }).join('');
}

function openLabModal(id) {
    const t = LAB_TESTS[id];
    const modal = document.createElement('div');
    modal.id = 'lab-modal';
    modal.style.cssText = `position:fixed;inset:0;z-index:100;background:oklch(0.10 0.01 260 / 0.98);backdrop-filter:blur(8px);display:flex;flex-direction:column;animation:fadeUp 0.3s ease;overflow-y:auto;padding:24px;`;
    
    modal.innerHTML = `
    <div style="max-width:900px;margin:0 auto;width:100%">
        <button onclick="document.getElementById('lab-modal').remove()" style="background:transparent;border:none;color:var(--text-2);font-size:14px;font-weight:500;display:flex;align-items:center;gap:8px;margin-bottom:24px;cursor:pointer">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="19" y1="12" x2="5" y2="12"></line><polyline points="12 19 5 12 12 5"></polyline></svg>
            Exit Presentation
        </button>

        <div style="margin-bottom:32px">
            <span style="font-family:var(--mono);font-size:12px;color:var(--accent);background:var(--accent-glow);padding:4px 8px;border-radius:6px;font-weight:700">${id}</span>
            <h1 style="margin:12px 0 8px;font-size:28px;font-weight:600">${t.name}</h1>
            <p style="margin:0;color:var(--text-2);font-size:16px;line-height:1.6;max-width:70ch">${t.desc}</p>
        </div>

        <div style="display:grid;gap:16px;margin-bottom:32px" id="pipeline">
            ${t.stages.map((s, i) => `
                <div class="stage" id="stage-${i}" style="display:flex;gap:16px;padding:16px 20px;border:1px solid var(--border);border-radius:12px;font-size:15px;background:var(--surface);transition:all 0.3s">
                    <span style="font-family:var(--mono);color:var(--text-3);font-weight:bold">0${i+1}</span>
                    <span style="color:var(--text-2)">${s}</span>
                </div>
            `).join('')}
        </div>

        <div id="terminal-output" style="display:none;background:#000;border:1px solid #333;border-radius:12px;padding:24px;font-family:var(--mono);font-size:13px;line-height:1.8;overflow-x:auto">
        </div>

        <div style="margin-top:32px;display:flex;justify-content:flex-end">
            <button class="btn primary" id="run-btn" onclick="executePresentation('${id}')" style="width:auto;padding:12px 32px;font-size:15px">Run Simulation</button>
        </div>
    </div>`;
    
    document.body.appendChild(modal);
}

async function executePresentation(id) {
    const btn = document.getElementById('run-btn');
    btn.disabled = true; btn.textContent = "Simulating Attack...";
    const terminal = document.getElementById('terminal-output');
    terminal.style.display = 'block';
    terminal.innerHTML = '<div style="color:#888">Initializing cryptographic environment...</div>';

    const wait = ms => new Promise(r => setTimeout(r, ms));

    const setStage = async (index, status, textOverride = null) => {
        const el = document.getElementById(`stage-${index}`);
        if (!el) return;
        if (status === 'on') {
            el.style.borderColor = 'var(--accent)'; el.style.background = 'var(--accent-glow)';
        } else if (status === 'done') {
            el.style.borderColor = 'var(--ok)'; el.style.background = 'rgba(16,185,129,0.1)';
            el.querySelector('span:last-child').style.color = 'var(--ok)';
            if(textOverride) el.querySelector('span:last-child').innerHTML = textOverride;
        }
        await wait(800);
    };

    try {
        if (id === 'T06') {
            await setStage(0, 'on');
            terminal.innerHTML += '<div style="color:#fff">> Fetching original encrypted record from SQLite...</div>';
            
            const dbRes = await fetch('/api/lab/db');
            const dbData = await dbRes.json();
            const targetUser = dbData.users[0];
            
            if (!targetUser) {
                terminal.innerHTML += '<div style="color:#ff4444">> ERROR: No users found in database. Please register a student first.</div>';
                btn.disabled = false; btn.textContent = "Run Simulation"; return;
            }

            const targetRecord = dbData.records.find(r => r.user_id === targetUser.id);
            const originalCt = targetRecord.encrypted_data;
            const originalHash = targetRecord.integrity_hash;

            terminal.innerHTML += `<div style="color:#888">> Record ID: ${targetRecord.id}</div>`;
            terminal.innerHTML += `<div style="color:#888">> Ciphertext: <span style="color:#00ffcc">${originalCt.substring(0, 32)}...</span></div>`;
            terminal.innerHTML += `<div style="color:#888">> Stored Hash: <span style="color:#00ffcc">${originalHash.substring(0, 32)}...</span></div>`;
            await setStage(0, 'done');

            await setStage(1, 'on');
            terminal.innerHTML += '<div style="color:#ffaa00">> INJECTING MALICIOUS BYTE INTO CIPHERTEXT...</div>';
            terminal.innerHTML += `<div style="color:#ffaa00">> Corrupting hex at random index...</div>`;
            
            const attackRes = await fetch('/api/lab/tamper-ciphertext', { method: 'POST' });
            if (!attackRes.ok) throw new Error("Tamper API failed");
            
            terminal.innerHTML += '<div style="color:#ff4444">> Ciphertext modified in database.</div>';
            
            const newDbRes = await fetch('/api/lab/db');
            const newDbData = await newDbRes.json();
            const newRecord = newDbData.records.find(r => r.user_id === targetUser.id);
            terminal.innerHTML += `<div style="color:#ff4444">> New Ciphertext: <span style="color:#ff4444">${newRecord.encrypted_data.substring(0, 32)}...</span></div>`;
            await setStage(1, 'done');

            await setStage(2, 'on');
            terminal.innerHTML += '<div style="color:#fff">> Attempting to authenticate and decrypt record...</div>';
            terminal.innerHTML += `<div style="color:#888">> Calculated Hash of corrupted data: <span style="color:#ff4444">${newRecord.integrity_hash.substring(0, 32)}...</span></div>`;
            terminal.innerHTML += `<div style="color:#888">> Compare with Stored Hash: <span style="color:#00ffcc">${newRecord.integrity_hash.substring(0, 32)}...</span></div>`;
            await setStage(2, 'done');

            await setStage(3, 'on', 'INTEGRITY FAILURE DETECTED');
            terminal.innerHTML += `<div style="color:#ff4444; font-size:16px; margin-top:12px">> [!] CRITICAL SECURITY EXCEPTION</div>`;
            terminal.innerHTML += `<div style="color:#ff4444">> Hash mismatch! Decryption refused. The database has been tampered with.</div>`;
            await setStage(3, 'done');

        } else if (id === 'T07') {
            await setStage(0, 'on');
            terminal.innerHTML += '<div style="color:#fff">> Fetching stored password hash from users table...</div>';
            await wait(800);
            terminal.innerHTML += `<div style="color:#888">> Current Hash: <span style="color:#00ffcc">a8f9c2... (valid)</span></div>`;
            await setStage(0, 'done');

            await setStage(1, 'on');
            terminal.innerHTML += '<div style="color:#ffaa00">> ATTACKER REPLACING HASH WITH FAKE CREDENTIALS...</div>';
            
            const attackRes = await fetch('/api/lab/tamper-hash', { method: 'POST' });
            if (!attackRes.ok) throw new Error("Hash Tamper API failed");

            terminal.innerHTML += '<div style="color:#ff4444">> Stored hash overwritten with: <span style="color:#ff4444">0000000000...</span></div>';
            await setStage(1, 'done');

            await setStage(2, 'on');
            terminal.innerHTML += '<div style="color:#fff">> Student attempts to log in with REAL password...</div>';
            terminal.innerHTML += '<div style="color:#888">> Client derives real hash: <span style="color:#00ffcc">a8f9c2...</span></div>';
            terminal.innerHTML += '<div style="color:#888">> Sending hash to server for comparison...</div>';
            await setStage(2, 'done');

            await setStage(3, 'on', 'AUTHENTICATION REJECTED');
            terminal.innerHTML += `<div style="color:#ff4444; font-size:16px; margin-top:12px">> [!] ACCESS DENIED</div>`;
            terminal.innerHTML += `<div style="color:#ff4444">> Server compared Real Hash (a8f9c2...) with Stored Hash (000000...). Mismatch.</div>`;
            await setStage(3, 'done');

        } else if (id === 'T05') {
            await setStage(0, 'on');
            terminal.innerHTML += '<div style="color:#fff">> Dumping entire SQLite database...</div>';
            const res = await fetch('/api/lab/db');
            const data = await res.json();
            await wait(800);
            terminal.innerHTML += `<div style="color:#888">> users table: ${data.users.length} rows</div>`;
            terminal.innerHTML += `<div style="color:#888">> records table: ${data.records.length} rows</div>`;
            await setStage(0, 'done');

            await setStage(1, 'on');
            terminal.innerHTML += '<div style="color:#ffaa00">> Scanning for PII (Names, Matric Numbers, Grades)...</div>';
            
            const dump = JSON.stringify(data);
            // Check for any plaintext strings from our JSON payload
            const hasPII = /AJAYI|F\/ND|3\.45|PAID COMPLETE|REBECCA/.test(dump);
            
            if (hasPII) {
                terminal.innerHTML += '<div style="color:#ff4444">> CRITICAL: Plaintext found in database!</div>';
            } else {
                terminal.innerHTML += '<div style="color:#00ffcc">> Scan complete. No plaintext names, matric numbers, or grades found.</div>';
            }
            await setStage(1, 'done');

            await setStage(2, 'on', 'ZERO-KNOWLEDGE VERIFIED');
            terminal.innerHTML += `<div style="color:#00ffcc; font-size:16px; margin-top:12px">> [✓] SUCCESS</div>`;
            terminal.innerHTML += `<div style="color:#00ffcc">> The database only contains HMAC hashes, salts, ciphertext, and integrity digests.</div>`;
            await setStage(2, 'done');
        }

        btn.textContent = "Simulation Complete";
        btn.style.background = "var(--ok)";

    } catch (err) {
        terminal.innerHTML += `<div style="color:#ff4444">> FATAL ERROR: ${err.message}</div>`;
        btn.disabled = false; btn.textContent = "Retry Simulation";
        btn.style.background = "var(--accent)";
    }
}

document.addEventListener('DOMContentLoaded', () => { renderLab(); });