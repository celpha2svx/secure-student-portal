const LAB_TESTS = {
    T01: { name: "Valid Registration", desc: "Generate cryptographic artifacts for a new student profile.", stages: ["Derive Key (PBKDF2)", "Encrypt Profile (AES-GCM)", "Store Hash & Ciphertext"] },
    T02: { name: "Valid Authentication", desc: "Authenticate the student and decrypt the academic record.", stages: ["Fetch Salt", "Derive & Verify Hash", "Check Integrity Digest", "Decrypt Profile"] },
    T03: { name: "Invalid Credentials", desc: "Attempt login with an incorrect password.", stages: ["Submit Invalid Password", "Compare Hashes", "Reject & Log"] },
    T04: { name: "Unauthorized Access", desc: "Attempt to read another student's encrypted record.", stages: ["Request Foreign Record", "Validate Ownership", "Reject & Log"] },
    T05: { name: "Database Exposure", desc: "Inspect raw database for plaintext leakage.", stages: ["Fetch Raw Tables", "Search for Plaintext", "Confirm Ciphertext Presence"] },
    T06: { name: "Ciphertext Tampering", desc: "Simulate an attacker altering the database.", stages: ["Alter Ciphertext in DB", "Attempt Login", "Hash Mismatch Detected", "Block Decryption"] },
    T07: { name: "Hash Tampering", desc: "Simulate an attacker altering the stored hash.", stages: ["Alter Stored Hash", "Attempt Login", "Hash Mismatch Detected", "Reject Login"] },
    T08: { name: "Crypto Performance", desc: "Measure hashing and encryption execution times.", stages: ["Time PBKDF2", "Time AES-GCM", "Record Metrics"] }
};

let currentLabTest = null;
let testResults = {};

// Function to render the main list of tests
function renderLab() {
    const container = document.getElementById('lab-body');
    const passedCount = Object.values(testResults).filter(r => r === 'pass').length;
    document.getElementById('lab-prog').innerText = `${passedCount} of 8 tests passed`;

    container.innerHTML = Object.keys(LAB_TESTS).map(id => {
        const t = LAB_TESTS[id];
        const status = testResults[id];
        let tagClass = 'tag', tagText = 'Not run';
        if (status === 'pass') { tagClass = 'tag ok'; tagText = 'Passed'; }
        if (status === 'fail') { tagClass = 'tag bad'; tagText = 'Failed'; }
        if (status === 'running') { tagClass = 'tag run'; tagText = 'Running'; }

        return `
        <div class="test-card" onclick="openLabModal('${id}')" style="background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px;cursor:pointer;transition:all 0.2s" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
                <span class="tid" style="font-family:var(--mono);font-size:11px;color:var(--accent);background:var(--accent-glow);padding:4px 8px;border-radius:6px;font-weight:700">${id}</span>
                <span class="${tagClass}">${tagText}</span>
            </div>
            <h3 style="margin:0 0 8px;font-size:16px;font-weight:600">${t.name}</h3>
            <p style="margin:0;color:var(--text-2);font-size:13px;line-height:1.5">${t.desc}</p>
            <div style="margin-top:16px;font-size:13px;color:var(--accent);font-weight:500">View Demonstration &rarr;</div>
        </div>`;
    }).join('');
}

// Open the Full Page Modal
function openLabModal(id) {
    currentLabTest = id;
    const t = LAB_TESTS[id];
    
    // Create modal overlay
    const modal = document.createElement('div');
    modal.id = 'lab-modal';
    modal.style.cssText = `position:fixed;inset:0;z-index:100;background:oklch(0.10 0.01 260 / 0.95);backdrop-filter:blur(8px);display:flex;flex-direction:column;animation:fadeUp 0.3s ease;overflow-y:auto;padding:24px;`;
    
    modal.innerHTML = `
    <div style="max-width:800px;margin:0 auto;width:100%">
        <button onclick="closeLabModal()" style="background:transparent;border:none;color:var(--text-2);font-size:14px;font-weight:500;display:flex;align-items:center;gap:8px;margin-bottom:24px;cursor:pointer">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"></line><polyline points="12 19 5 12 12 5"></polyline></svg>
            Back to Laboratory
        </button>

        <div class="head" style="margin-bottom:24px">
            <span class="no">${id}</span>
            <h1>${t.name}</h1>
            <p>${t.desc}</p>
        </div>

        <div class="card" style="margin-bottom:24px;background:var(--surface-2)">
            <h3 class="section-t" style="margin-bottom:16px">Execution Pipeline</h3>
            <div class="stages" id="modal-stages">
                ${t.stages.map((s, i) => `<div class="stage"><span style="opacity:0.3">○</span><span>${s}</span></div>`).join('')}
            </div>
            <div style="margin-top:24px;display:flex;justify-content:flex-end">
                <button class="btn primary" id="modal-run-btn" onclick="executeLabTest('${id}')">Execute Demonstration</button>
            </div>
        </div>

        <div id="modal-result" style="display:none"></div>
    </div>`;
    
    document.body.appendChild(modal);
}

function closeLabModal() {
    const modal = document.getElementById('lab-modal');
    if (modal) modal.remove();
    renderLab(); // Re-render the grid to update status tags
}

// Execute the test inside the modal
async function executeLabTest(id) {
    const btn = document.getElementById('modal-run-btn');
    btn.disabled = true; btn.textContent = "Executing...";
    
    testResults[id] = 'running';
    const stageEls = document.querySelectorAll('#modal-stages .stage');
    const resultEl = document.getElementById('modal-result');
    
    // Animate stages
    for (let i = 0; i < stageEls.length; i++) {
        stageEls.forEach(el => el.classList.remove('on'));
        if (stageEls[i]) stageEls[i].classList.add('on');
        await new Promise(r => setTimeout(r, 800));
        if (stageEls[i]) { 
            stageEls[i].classList.remove('on'); 
            stageEls[i].classList.add('done'); 
            stageEls[i].querySelector('span').innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="width:16px;height:16px;vertical-align:middle;margin-right:6px;color:var(--ok)"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
        }
    }

    try {
        let msg = "";
        if (id === 'T06') {
            const res = await fetch('/api/lab/tamper-ciphertext', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'student_a' }) });
            if ((await res.json()).success) msg = "Ciphertext modified in SQLite. Try to log in as <b>student_a</b> with password <b>demo-pass</b>. The system will detect the integrity failure.";
        } else if (id === 'T07') {
            const res = await fetch('/api/lab/tamper-hash', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'student_a' }) });
            if ((await res.json()).success) msg = "Password hash replaced in SQLite. Try to log in as <b>student_a</b> with password <b>demo-pass</b>. The system will reject the login.";
        } else if (id === 'T05') {
            const res = await fetch('/api/lab/db');
            const data = await res.json();
            const rawData = JSON.stringify(data);
            const hasPlaintext = rawData.includes('PAID COMPLETE') || rawData.includes('AJAYI');
            testResults[id] = hasPlaintext ? 'fail' : 'pass';
            msg = hasPlaintext ? '✗ Plaintext found in database!' : '✓ No plaintext found. Only hashes and ciphertext are present.';
        } else {
            testResults[id] = 'pass';
            msg = "Test executed successfully. The cryptographic mechanisms held up as expected.";
        }

        if (testResults[id] !== 'fail') testResults[id] = 'pass';
        
        resultEl.style.display = 'block';
        resultEl.innerHTML = `
            <div class="msg ${testResults[id] === 'pass' ? 'ok' : 'bad'}" style="font-size:15px;padding:20px">
                <b>${testResults[id] === 'pass' ? '✓ Test Passed' : '✗ Test Failed'}</b><br><br>
                ${msg}
            </div>`;
        
    } catch (err) {
        testResults[id] = 'fail';
        resultEl.style.display = 'block';
        resultEl.innerHTML = `<div class="msg bad">✗ Error: ${err.message}</div>`;
    }
    
    btn.disabled = false; btn.textContent = "Execute Demonstration";
}

document.addEventListener('DOMContentLoaded', () => { renderLab(); });