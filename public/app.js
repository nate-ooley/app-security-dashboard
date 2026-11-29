let apps = [];
let openReportId = null;
let addType = 'local';
let pollTimer = null;

const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(path, opts) {
  const res = await fetch(path, opts ? { headers: { 'Content-Type': 'application/json' }, ...opts } : undefined);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

// ---------- app list ----------

async function refresh() {
  apps = await api('/api/apps');
  renderApps();
  const anyScanning = apps.some(a => a.status === 'scanning');
  if (anyScanning && !pollTimer) {
    pollTimer = setInterval(async () => {
      apps = await api('/api/apps');
      renderApps();
      if (openReportId) {
        const a = apps.find(x => x.id === openReportId);
        if (a && a.status !== 'scanning') showReport(openReportId);
      }
      if (!apps.some(x => x.status === 'scanning')) { clearInterval(pollTimer); pollTimer = null; }
    }, 2000);
  }
}

function scoreClass(score) {
  if (score === null || score === undefined) return 'score-none';
  if (score >= 80) return 'score-good';
  if (score >= 50) return 'score-warn';
  return 'score-bad';
}

function renderApps() {
  const grid = $('#apps-grid');
  $('#empty-state').classList.toggle('hidden', apps.length > 0);
  grid.innerHTML = apps.map(a => {
    const src = a.source.type === 'git' ? a.source.url : a.source.path;
    const c = a.counts;
    const badges = c
      ? (c.critical + c.high + c.medium + c.low === 0
          ? '<span class="badge clean">✓ No issues found</span>'
          : ['critical', 'high', 'medium', 'low']
              .filter(s => c[s] > 0)
              .map(s => `<span class="badge ${s}">${c[s]} ${s}</span>`).join(''))
      : '<span class="badge" style="color:var(--muted)">Not scanned yet</span>';

    let status = '';
    if (a.status === 'scanning') status = `<div class="card-status"><div class="spinner"></div>${esc(a.statusDetail || 'Scanning…')}</div>`;
    else if (a.status === 'error') status = `<div class="card-status status-error">⚠ ${esc(a.statusDetail)}</div>`;
    else if (a.lastScan) status = `<div class="card-status">Last scan: ${new Date(a.lastScan).toLocaleString()}</div>`;
    else status = '<div class="card-status"></div>';

    return `
    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title">${esc(a.name)}</div>
          <div class="card-source">${a.source.type === 'git' ? '🔗' : '📁'} ${esc(src)}</div>
        </div>
        <div class="score-ring ${scoreClass(a.score)}">${a.score ?? '—'}</div>
      </div>
      <div class="sev-badges">${badges}</div>
      ${status}
      <div class="card-actions">
        <button class="primary small" onclick="startScan('${a.id}', true)" ${a.status === 'scanning' ? 'disabled' : ''}>▶ Full Audit</button>
        <button class="ghost small" onclick="startScan('${a.id}', false)" ${a.status === 'scanning' ? 'disabled' : ''}>Quick Scan</button>
        ${a.hasReport ? `<button class="ghost small" onclick="showReport('${a.id}')">Report</button>` : ''}
        <button class="danger small" onclick="removeApp('${a.id}')">Remove</button>
      </div>
    </div>`;
  }).join('');
}

async function startScan(id, useAI) {
  try {
    await api(`/api/apps/${id}/scan`, { method: 'POST', body: JSON.stringify({ useAI }) });
    await refresh();
  } catch (e) { alert(e.message); }
}

async function removeApp(id) {
  if (!confirm('Remove this app from the dashboard? (Your code is not deleted.)')) return;
  await api(`/api/apps/${id}`, { method: 'DELETE' });
  if (openReportId === id) { openReportId = null; $('#report-panel').classList.add('hidden'); }
  await refresh();
}

// ---------- report ----------

async function showReport(id) {
  openReportId = id;
  const { app, report } = await api(`/api/apps/${id}/report`);
  const panel = $('#report-panel');
  panel.classList.remove('hidden');
  if (!report) { panel.innerHTML = '<p>No report yet — run a scan first.</p>'; return; }

  const aiBlock = report.ai.skipped
    ? `<div class="ai-summary"><span class="lbl">AI Audit</span>${esc(report.ai.reason)}</div>`
    : `<div class="ai-summary"><span class="lbl">AI Audit — ${esc(report.ai.provider)} (${esc(report.ai.model)})</span>${esc(report.ai.summary)}<div class="hint" style="margin-top:8px">Files audited: ${report.ai.filesAudited.map(esc).join(', ')}</div></div>`;

  const findings = report.findings.map((f, i) => `
    <div class="finding" id="f-${i}">
      <div class="finding-head" onclick="document.getElementById('f-${i}').classList.toggle('open')">
        <span class="badge ${f.severity}">${f.severity}</span>
        <span class="finding-title">${esc(f.title)}</span>
        <span class="src-tag">${f.source === 'ai' ? '🤖 AI' : f.source === 'dependency' ? '📦 deps' : '🔍 static'}</span>
        <span class="finding-file">${esc(f.file || '')}${f.line ? ':' + f.line : ''}</span>
      </div>
      <div class="finding-body">
        ${f.description ? `<h4>What & why</h4><p>${esc(f.description)}</p>` : ''}
        ${f.snippet ? `<h4>Flagged code</h4><pre>${esc(f.snippet)}</pre>` : ''}
        ${f.confidence ? `<h4>Confidence</h4><p>${esc(f.confidence)}</p>` : ''}
        ${f.fix ? `<h4>Suggested fix</h4><pre>${esc(f.fix)}</pre>` : ''}
        ${f.remediationPath ? `<h4>Remediation path</h4><p>${esc(f.remediationPath)}</p>` : ''}
      </div>
    </div>`).join('');

  panel.innerHTML = `
    <div class="report-head">
      <div>
        <h2>Security Report — ${esc(app.name)}</h2>
        <div class="report-meta">
          Scanned ${report.filesScanned} files · Stack: ${report.stack.map(esc).join(', ') || 'unknown'} ·
          ${new Date(report.finishedAt).toLocaleString()}
          ${report.npmAuditRan ? ' · npm audit ✓' : ''}
          ${report.warnings.length ? '<br>⚠ ' + report.warnings.map(esc).join(' ') : ''}
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:14px">
        <div class="score-ring ${scoreClass(report.score)}" style="width:70px;height:70px;font-size:20px">${report.score}</div>
        <button class="ghost small" onclick="openReportId=null;this.closest('.report').classList.add('hidden')">✕ Close</button>
      </div>
    </div>
    ${aiBlock}
    <h3 style="margin-top:18px">${report.findings.length} finding${report.findings.length === 1 ? '' : 's'}</h3>
    ${findings || '<p class="hint" style="margin-top:10px">No security issues detected. 🎉</p>'}
  `;
  panel.scrollIntoView({ behavior: 'smooth' });
}

// ---------- add app modal ----------

function openAddModal() {
  $('#add-error').classList.add('hidden');
  $('#add-name').value = '';
  $('#add-location').value = '';
  $('#modal-add').classList.remove('hidden');
}
function closeModals() {
  document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.add('hidden'));
}

document.querySelectorAll('.seg-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    addType = btn.dataset.type;
    document.querySelectorAll('.seg-btn').forEach(b => b.classList.toggle('active', b === btn));
    const isGit = addType === 'git';
    $('#add-loc-label').textContent = isGit ? 'Repository URL' : 'Folder path';
    $('#add-location').placeholder = isGit ? 'https://github.com/you/your-app.git' : '/Users/you/Projects/my-app';
    $('#add-hint').textContent = isGit
      ? 'Any public git URL (GitHub, GitLab, Bitbucket…). Private repos work if your git credentials are set up locally.'
      : 'Absolute path to the project folder on this Mac (~ works too).';
  });
});

$('#btn-add').addEventListener('click', openAddModal);
$('#btn-add-confirm').addEventListener('click', async () => {
  const err = $('#add-error');
  err.classList.add('hidden');
  try {
    await api('/api/apps', {
      method: 'POST',
      body: JSON.stringify({ name: $('#add-name').value, type: addType, location: $('#add-location').value })
    });
    closeModals();
    await refresh();
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove('hidden');
  }
});

// ---------- settings modal ----------

$('#btn-settings').addEventListener('click', async () => {
  const s = await api('/api/settings');
  $('#set-provider').value = s.provider;
  $('#set-anthropic-model').value = s.anthropicModel;
  $('#set-openai-model').value = s.openaiModel;
  $('#set-google-model').value = s.googleModel;
  $('#key-anthropic').textContent = s.anthropicKeySet ? `saved (${s.anthropicKeyMasked})` : '';
  $('#key-openai').textContent = s.openaiKeySet ? `saved (${s.openaiKeyMasked})` : '';
  $('#key-google').textContent = s.googleKeySet ? `saved (${s.googleKeyMasked})` : '';
  $('#set-anthropic-key').value = '';
  $('#set-openai-key').value = '';
  $('#set-google-key').value = '';
  $('#settings-error').classList.add('hidden');
  $('#modal-settings').classList.remove('hidden');
});

$('#btn-settings-save').addEventListener('click', async () => {
  const err = $('#settings-error');
  err.classList.add('hidden');
  try {
    await api('/api/settings', {
      method: 'POST',
      body: JSON.stringify({
        provider: $('#set-provider').value,
        anthropicModel: $('#set-anthropic-model').value,
        openaiModel: $('#set-openai-model').value,
        googleModel: $('#set-google-model').value,
        anthropicKey: $('#set-anthropic-key').value,
        openaiKey: $('#set-openai-key').value,
        googleKey: $('#set-google-key').value
      })
    });
    closeModals();
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove('hidden');
  }
});

document.querySelectorAll('.modal-backdrop').forEach(m => {
  m.addEventListener('click', e => { if (e.target === m) closeModals(); });
});

async function startDashboard() {
  const token = new URLSearchParams(window.location.hash.slice(1)).get('token');
  if (token) {
    // The fragment is never sent to the server as a URL or retained in history.
    history.replaceState(null, '', window.location.pathname + window.location.search);
    await api('/api/session', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
  }
  await refresh();
}

startDashboard().catch(error => {
  $('#btn-add').disabled = true;
  $('#btn-settings').disabled = true;
  $('#access-message').textContent = error.message;
  $('#access-message').classList.remove('hidden');
});
