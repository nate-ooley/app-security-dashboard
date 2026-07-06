// AI audit layer: sends the most security-relevant files to Claude, OpenAI,
// or Gemini and returns structured findings.
const fs = require('fs');
const path = require('path');
const Anthropic = require('@anthropic-ai/sdk');

const MAX_AI_FILES = 12;
const MAX_FILE_CHARS = 12000;
const MAX_TOTAL_CHARS = 90000;

const INTERESTING = [
  /auth/i, /login/i, /session/i, /token/i, /password/i, /crypto/i, /secur/i,
  /payment/i, /admin/i, /upload/i, /middleware/i, /server/i, /api/i, /route/i,
  /config/i, /settings/i, /db/i, /database/i, /query/i, /user/i
];
const ENTRY_POINTS = [
  'server.js', 'app.js', 'index.js', 'main.js', 'app.py', 'main.py', 'manage.py',
  'application.rb', 'main.go', 'index.php', 'settings.py', 'app.ts', 'main.ts',
  'server.ts', 'index.ts'
];

// Pick which files to send: static-finding files first, then entry points,
// then security-adjacent names, within a total size budget.
function pickFiles(root, allFiles, staticFindings) {
  const scored = allFiles.map(f => {
    let score = 0;
    const base = path.basename(f).toLowerCase();
    if (staticFindings.some(x => x.file === f)) score += 100;
    if (ENTRY_POINTS.includes(base)) score += 50;
    for (const re of INTERESTING) if (re.test(f)) score += 10;
    if (base === 'package.json' || base === 'requirements.txt' || base === 'dockerfile') score += 20;
    if (/\.(json|yml|yaml|toml|ini|cfg|conf|xml|properties)$/i.test(f) && score < 20) score -= 5;
    return { f, score };
  }).filter(x => x.score > 0).sort((a, b) => b.score - a.score);

  const picked = [];
  let total = 0;
  for (const { f } of scored) {
    if (picked.length >= MAX_AI_FILES) break;
    let text;
    try { text = fs.readFileSync(path.join(root, f), 'utf8'); } catch { continue; }
    if (!text.trim()) continue;
    const clipped = text.length > MAX_FILE_CHARS ? text.slice(0, MAX_FILE_CHARS) + '\n... [truncated]' : text;
    if (total + clipped.length > MAX_TOTAL_CHARS) continue;
    total += clipped.length;
    picked.push({ file: f, content: clipped });
  }
  return picked;
}

function buildPrompt(appName, stack, files, staticFindings) {
  const staticSummary = staticFindings.slice(0, 30).map(f =>
    `- [${f.severity}] ${f.title} at ${f.file}:${f.line || '?'}`
  ).join('\n') || '(none)';

  const fileBlocks = files.map(f =>
    `<file path="${f.file}">\n${f.content}\n</file>`
  ).join('\n\n');

  return `You are a senior application security engineer performing a code audit of the app "${appName}" (stack: ${stack.join(', ') || 'unknown'}).

A static scanner already flagged these (verify or refute them where the code is included, but focus on issues it CANNOT catch: broken auth logic, missing authorization checks, IDOR, insecure data flows, race conditions, logic flaws, missing input validation, unsafe defaults):
${staticSummary}

Source files:

${fileBlocks}

Report every real security issue you find, including ones you are uncertain about — include a confidence level so they can be triaged. Do not report pure style issues.

Respond with ONLY a JSON object, no markdown fences, matching exactly:
{
  "summary": "2-4 sentence overall security assessment of this codebase",
  "findings": [
    {
      "severity": "critical|high|medium|low",
      "confidence": "high|medium|low",
      "title": "short issue title",
      "file": "relative/path.js",
      "line": 42,
      "description": "what the issue is and why it matters, referencing the actual code",
      "fix": "concrete code-level fix, with a short code snippet where helpful",
      "remediationPath": "step-by-step path: immediate mitigation → proper fix → prevention"
    }
  ]
}
If a finding spans a whole file, set "line" to null.`;
}

function extractJson(text) {
  // Models sometimes wrap JSON in fences or prose; find the outermost object.
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/);
  if (fenced) text = fenced[1];
  const start = text.indexOf('{');
  const end = text.lastIndexOf('}');
  if (start === -1 || end === -1) throw new Error('No JSON object in model response');
  return JSON.parse(text.slice(start, end + 1));
}

async function callAnthropic(settings, prompt) {
  const client = new Anthropic({ apiKey: settings.anthropicKey });
  const stream = client.messages.stream({
    model: settings.anthropicModel || 'claude-opus-4-8',
    max_tokens: 32000,
    thinking: { type: 'adaptive' },
    system: 'You are a precise application security auditor. You respond only with valid JSON in the exact schema requested.',
    messages: [{ role: 'user', content: prompt }]
  });
  const msg = await stream.finalMessage();
  const text = msg.content.filter(b => b.type === 'text').map(b => b.text).join('');
  return { text, model: msg.model };
}

async function callOpenAI(settings, prompt) {
  const model = settings.openaiModel || 'gpt-5';
  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${settings.openaiKey}`
    },
    body: JSON.stringify({
      model,
      messages: [
        { role: 'system', content: 'You are a precise application security auditor. You respond only with valid JSON in the exact schema requested.' },
        { role: 'user', content: prompt }
      ],
      response_format: { type: 'json_object' }
    })
  });
  if (!res.ok) throw new Error(`OpenAI API error ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  return { text: data.choices[0].message.content, model: data.model || model };
}

async function callGoogle(settings, prompt) {
  const model = settings.googleModel || 'gemini-2.5-pro';
  const res = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': settings.googleKey
      },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: 'application/json' }
      })
    }
  );
  if (!res.ok) throw new Error(`Google API error ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  const text = (data.candidates?.[0]?.content?.parts || []).map(p => p.text || '').join('');
  if (!text) throw new Error('Empty response from Gemini');
  return { text, model };
}

async function runAiAudit({ root, appName, provider, settings, staticResult }) {
  const keyByProvider = {
    anthropic: settings.anthropicKey,
    openai: settings.openaiKey,
    google: settings.googleKey
  };
  if (!keyByProvider[provider]) {
    return { skipped: true, reason: `No API key configured for ${provider}. Add one in Settings.` };
  }

  const files = pickFiles(root, staticResult.files, staticResult.findings);
  if (files.length === 0) {
    return { skipped: true, reason: 'No readable source files found to send for AI audit.' };
  }

  const prompt = buildPrompt(appName, staticResult.stack, files, staticResult.findings);
  const callers = { anthropic: callAnthropic, openai: callOpenAI, google: callGoogle };
  const { text, model } = await callers[provider](settings, prompt);

  const parsed = extractJson(text);
  const findings = (Array.isArray(parsed.findings) ? parsed.findings : []).map(f => ({
    source: 'ai',
    ruleId: 'ai-audit',
    severity: ['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : 'medium',
    confidence: f.confidence || 'medium',
    title: String(f.title || 'AI finding').slice(0, 200),
    file: f.file || null,
    line: Number.isInteger(f.line) ? f.line : null,
    snippet: '',
    description: f.description || '',
    fix: f.fix || '',
    remediationPath: f.remediationPath || ''
  }));

  return {
    skipped: false,
    provider,
    model,
    filesAudited: files.map(f => f.file),
    summary: parsed.summary || '',
    findings
  };
}

module.exports = { runAiAudit };
