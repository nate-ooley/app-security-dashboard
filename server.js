const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const store = require('./lib/store');
const { runStaticScan } = require('./lib/scanner');
const { runAiAudit } = require('./lib/ai');
const { createAccess } = require('./lib/access');

const app = express();
const PORT = Number(process.env.PORT || 3000);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error('PORT must be an integer from 1 to 65535.');
const REPOS_DIR = path.join(__dirname, 'repos');
const access = createAccess({ port: PORT });

app.use(access.requestBoundary);
app.use(express.json({ limit: '2mb' }));
app.post('/api/session', access.openSession);
app.use('/api', access.requireSession);
app.delete('/api/session', access.closeSession);
app.use(express.static(path.join(__dirname, 'public')));

let db = store.load();
const persist = () => store.save(db);

const SEV_WEIGHT = { critical: 25, high: 12, medium: 5, low: 1 };

function scoreFromFindings(findings) {
  let penalty = 0;
  for (const f of findings) penalty += SEV_WEIGHT[f.severity] || 1;
  return Math.max(0, 100 - Math.min(100, penalty));
}

function severityCounts(findings) {
  const c = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) c[f.severity] = (c[f.severity] || 0) + 1;
  return c;
}

function publicApp(a) {
  // Strip the heavy report body from list responses
  const { report, ...rest } = a;
  return {
    ...rest,
    hasReport: !!report,
    score: report ? report.score : null,
    counts: report ? report.counts : null,
    lastScan: report ? report.finishedAt : null
  };
}

function resolveAppRoot(a) {
  if (a.source.type === 'local') return access.authorizeLocalRoot(a.source.path);
  if (!/^[a-f0-9]{12}$/.test(a.id)) throw new Error('Invalid registered repository identity.');
  return path.join(REPOS_DIR, a.id);
}

// ---------- apps ----------

app.get('/api/apps', (req, res) => {
  res.json(db.apps.map(publicApp));
});

app.post('/api/apps', (req, res) => {
  const { name, type, location } = req.body || {};
  if (typeof name !== 'string' || !name.trim() || !['git', 'local'].includes(type) || typeof location !== 'string' || !location.trim()) {
    return res.status(400).json({ error: 'A name, local/git type and location are required.' });
  }

  const id = crypto.randomBytes(6).toString('hex');
  const source = type === 'git'
    ? { type: 'git', url: location.trim() }
    : { type: 'local', path: location.trim() };

  if (source.type === 'local') {
    try { source.path = access.authorizeLocalRoot(source.path); }
    catch { return res.status(400).json({ error: 'Select a source folder within DASHBOARD_ALLOWED_ROOTS.' }); }
  } else {
    if (!/^(https?:\/\/|git@)[\w.@:\/\-~]+$/.test(source.url)) {
      return res.status(400).json({ error: 'That does not look like a valid git URL' });
    }
  }

  const appEntry = { id, name: name.trim(), source, status: 'idle', statusDetail: '', createdAt: new Date().toISOString(), report: null };
  db.apps.push(appEntry);
  persist();
  res.json(publicApp(appEntry));
});

app.delete('/api/apps/:id', (req, res) => {
  const idx = db.apps.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'App not found' });
  const [removed] = db.apps.splice(idx, 1);
  persist();
  // Remove local clone if we made one
  if (removed.source.type === 'git') {
    fs.rmSync(path.join(REPOS_DIR, removed.id), { recursive: true, force: true });
  }
  res.json({ ok: true });
});

// ---------- scanning ----------

function setStatus(a, status, detail) {
  a.status = status;
  a.statusDetail = detail || '';
  persist();
}

async function performScan(a, options) {
  try {
    // 1. Get the code locally
    let root = resolveAppRoot(a);
    if (a.source.type === 'git') {
      fs.mkdirSync(REPOS_DIR, { recursive: true });
      if (fs.existsSync(path.join(root, '.git'))) {
        setStatus(a, 'scanning', 'Pulling latest changes…');
        try { execFileSync('git', ['-C', root, 'pull', '--ff-only'], { timeout: 120000 }); } catch { /* keep existing clone */ }
      } else {
        setStatus(a, 'scanning', 'Cloning repository…');
        fs.rmSync(root, { recursive: true, force: true });
        execFileSync('git', ['clone', '--depth', '1', a.source.url, root], { timeout: 300000 });
      }
    }
    if (!fs.existsSync(root)) throw new Error(`Code folder not found: ${root}`);

    // 2. Static scan
    setStatus(a, 'scanning', 'Running static security analysis…');
    const staticResult = runStaticScan(root);

    // 3. AI audit
    let ai = { skipped: true, reason: 'AI audit disabled for this scan.' };
    if (options.useAI) {
      const provider = options.provider || db.settings.provider;
      setStatus(a, 'scanning', `Running AI audit via ${provider}…`);
      try {
        ai = await runAiAudit({ root, appName: a.name, provider, settings: db.settings, staticResult });
      } catch (e) {
        ai = { skipped: true, reason: `AI audit failed: ${e.message}` };
      }
    }

    const findings = staticResult.findings.concat(ai.skipped ? [] : ai.findings);
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    findings.sort((x, y) => (order[x.severity] ?? 4) - (order[y.severity] ?? 4));

    a.report = {
      finishedAt: new Date().toISOString(),
      filesScanned: staticResult.filesScanned,
      stack: staticResult.stack,
      npmAuditRan: staticResult.npmAuditRan,
      warnings: staticResult.warnings,
      ai: ai.skipped
        ? { skipped: true, reason: ai.reason }
        : { skipped: false, provider: ai.provider, model: ai.model, summary: ai.summary, filesAudited: ai.filesAudited },
      findings,
      counts: severityCounts(findings),
      score: scoreFromFindings(findings)
    };
    setStatus(a, 'done', '');
  } catch (e) {
    setStatus(a, 'error', e.message.slice(0, 500));
  }
}

app.post('/api/apps/:id/scan', (req, res) => {
  const a = db.apps.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: 'App not found' });
  if (a.status === 'scanning') return res.status(409).json({ error: 'Scan already in progress' });
  setStatus(a, 'scanning', 'Starting…');
  performScan(a, { useAI: req.body?.useAI !== false, provider: req.body?.provider });
  res.json({ ok: true });
});

app.get('/api/apps/:id/report', (req, res) => {
  const a = db.apps.find(x => x.id === req.params.id);
  if (!a) return res.status(404).json({ error: 'App not found' });
  res.json({ app: publicApp(a), report: a.report });
});

// ---------- settings ----------

const mask = k => (k ? k.slice(0, 7) + '…' + k.slice(-4) : '');

app.get('/api/settings', (req, res) => {
  const s = db.settings;
  res.json({
    provider: s.provider,
    anthropicModel: s.anthropicModel,
    openaiModel: s.openaiModel,
    googleModel: s.googleModel,
    anthropicKeySet: !!s.anthropicKey, anthropicKeyMasked: mask(s.anthropicKey),
    openaiKeySet: !!s.openaiKey, openaiKeyMasked: mask(s.openaiKey),
    googleKeySet: !!s.googleKey, googleKeyMasked: mask(s.googleKey)
  });
});

app.post('/api/settings', (req, res) => {
  const b = req.body || {};
  const s = db.settings;
  if (typeof b.provider === 'string' && ['anthropic', 'openai', 'google'].includes(b.provider)) s.provider = b.provider;
  for (const f of ['anthropicModel', 'openaiModel', 'googleModel']) {
    if (typeof b[f] === 'string' && b[f].trim()) s[f] = b[f].trim();
  }
  // Only overwrite keys when a new value is supplied; empty string clears explicitly via {clear:true}
  for (const [field, clearFlag] of [['anthropicKey', 'clearAnthropic'], ['openaiKey', 'clearOpenai'], ['googleKey', 'clearGoogle']]) {
    if (typeof b[field] === 'string' && b[field].trim()) s[field] = b[field].trim();
    if (b[clearFlag]) s[field] = '';
  }
  persist();
  res.json({ ok: true });
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`App Security Dashboard sign-in: ${access.signInUrl}`);
});
