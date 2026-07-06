// Static security scanner: walks a repo, runs regex-based checks for common
// vulnerability patterns, and runs `npm audit` when a lockfile is present.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', 'coverage',
  'vendor', '__pycache__', '.venv', 'venv', 'env', 'target', 'Pods', '.idea',
  '.vscode', 'DerivedData', '.gradle', '.dart_tool', '.svelte-kit'
]);

const CODE_EXTS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.rb', '.php', '.java',
  '.kt', '.go', '.rs', '.swift', '.m', '.c', '.cpp', '.h', '.cs', '.sh', '.bash',
  '.sql', '.html', '.vue', '.svelte', '.dart', '.scala', '.yml', '.yaml', '.json',
  '.env', '.tf', '.toml', '.ini', '.cfg', '.conf', '.xml', '.gradle', '.properties'
]);

const MAX_FILE_BYTES = 1024 * 1024; // skip files > 1 MB
const MAX_FILES = 5000;

// Each rule: id, severity, title, regex, remediation, which extensions it applies to (null = all)
const RULES = [
  {
    id: 'secret-aws-key', severity: 'critical', title: 'AWS access key committed to code',
    re: /AKIA[0-9A-Z]{16}/g,
    fix: 'Revoke this key in the AWS IAM console immediately, then load credentials from environment variables or an AWS credentials provider.',
    path: 'Rotate the key → remove it from the file → purge it from git history (git filter-repo or BFG) → add secret scanning to CI.'
  },
  {
    id: 'secret-private-key', severity: 'critical', title: 'Private key material committed to code',
    re: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    fix: 'Remove the private key from the repository and store it in a secrets manager (1Password, AWS Secrets Manager, Vault).',
    path: 'Rotate the key pair → delete the file → purge from git history → reference the key via env var or mounted secret.'
  },
  {
    id: 'secret-generic-api-key', severity: 'high', title: 'Hardcoded API key / secret',
    re: /(?:api[_-]?key|api[_-]?secret|client[_-]?secret|auth[_-]?token|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-\/+=.]{16,}['"]/gi,
    fix: 'Move the secret to an environment variable (process.env.X / os.environ) or a secrets manager and reference it at runtime.',
    path: 'Rotate the exposed credential → replace the literal with an env-var lookup → add a .env.example documenting required vars → gitignore .env.'
  },
  {
    id: 'secret-anthropic-openai', severity: 'critical', title: 'AI provider API key committed to code',
    re: /(sk-ant-[A-Za-z0-9\-_]{20,}|sk-[A-Za-z0-9]{40,}|AIza[0-9A-Za-z\-_]{30,})/g,
    fix: 'Revoke this key in the provider console immediately; these keys grant billable API access.',
    path: 'Rotate the key → load it from an environment variable → purge from git history.'
  },
  {
    id: 'secret-hardcoded-password', severity: 'high', title: 'Hardcoded password',
    re: /(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{6,}['"]/gi,
    fix: 'Never store passwords in source. Use environment variables, a secrets manager, or prompt for the credential at runtime.',
    path: 'Change the exposed password → replace with env-var lookup → audit access logs for misuse.'
  },
  {
    id: 'injection-eval', severity: 'high', title: 'Use of eval()/Function() — code injection risk',
    re: /\beval\s*\(|new\s+Function\s*\(/g, exts: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.php', '.rb'],
    fix: 'Replace eval with safe alternatives: JSON.parse for data, a lookup table for dynamic dispatch, or a proper parser.',
    path: 'Identify what input reaches eval → if any is user-controlled this is exploitable → refactor to a non-eval pattern → add a lint rule (no-eval).'
  },
  {
    id: 'injection-child-process', severity: 'medium', title: 'Shell command built from variables — command injection risk',
    re: /(?:exec|execSync|spawnSync?|system|popen|shell_exec)\s*\(\s*(?:[`'"][^)`'"]*\$\{|[`'"][^)`'"]*['"]\s*\+|f['"])/g,
    fix: 'Use argument-array APIs (execFile/spawn with an args array, subprocess.run([...])) so user input is never interpreted by a shell.',
    path: 'Trace the variables interpolated into the command → validate/allowlist them → switch to an arg-array API → add tests with hostile input.'
  },
  {
    id: 'injection-sql-concat', severity: 'high', title: 'SQL built by string concatenation/interpolation — SQL injection risk',
    re: /(?:SELECT|INSERT|UPDATE|DELETE)\s+[^;]{0,80}?(?:['"`]{1,2}\s*\+\s*\w|\$\{|%s['"]\s*%|\{\d?\}["']\s*\.format|f["'](?:SELECT|INSERT|UPDATE|DELETE))/gi,
    fix: 'Use parameterized queries / prepared statements (e.g. db.query("... WHERE id = ?", [id])) instead of concatenating values into SQL.',
    path: 'Find every query built with concatenation → convert to bound parameters → consider an ORM/query builder → add SQLi tests.'
  },
  {
    id: 'xss-innerhtml', severity: 'medium', title: 'innerHTML / dangerouslySetInnerHTML — XSS risk',
    re: /\.innerHTML\s*=|dangerouslySetInnerHTML|v-html=|document\.write\s*\(/g, exts: ['.js', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.html'],
    fix: 'Prefer textContent or framework templating. If HTML rendering is required, sanitize with DOMPurify first.',
    path: 'Check whether the assigned value can contain user input → sanitize or switch to textContent → add a CSP header as defense in depth.'
  },
  {
    id: 'crypto-weak-hash', severity: 'medium', title: 'Weak hash algorithm (MD5/SHA-1)',
    re: /createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\b|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']/g,
    fix: 'Use SHA-256+ for integrity. For passwords, use a dedicated KDF: bcrypt, scrypt, or argon2 — never a plain hash.',
    path: 'Determine what the hash protects → passwords: migrate to bcrypt/argon2 with rehash-on-login → signatures/integrity: move to SHA-256.'
  },
  {
    id: 'tls-disabled', severity: 'high', title: 'TLS certificate verification disabled',
    re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED.{0,5}=.{0,5}['"]?0|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER,\s*(?:false|0)|InsecureSkipVerify:\s*true/g,
    fix: 'Re-enable certificate verification. If you need to trust a private CA, add its cert to the trust store instead of disabling verification.',
    path: 'Remove the bypass → if it was added for a self-signed cert, install the CA properly → verify the connection still works.'
  },
  {
    id: 'net-http-url', severity: 'low', title: 'Plain-HTTP URL used for a request',
    re: /(?:fetch|axios|request|urlopen|get|post)\s*\(\s*['"]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0)/g,
    fix: 'Use https:// for all external endpoints so traffic cannot be intercepted or modified in transit.',
    path: 'Confirm the endpoint supports HTTPS → update the URL → consider enforcing HTTPS with an allowlist or lint rule.'
  },
  {
    id: 'cors-wildcard', severity: 'medium', title: 'CORS allows any origin',
    re: /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|cors\(\s*\{\s*origin\s*:\s*['"]\*['"]/g,
    fix: 'Restrict CORS to the specific origins your frontends use, especially on endpoints that use cookies or return private data.',
    path: 'List legitimate origins → replace the wildcard with an allowlist → verify credentialed requests are rejected from other origins.'
  },
  {
    id: 'debug-mode', severity: 'low', title: 'Debug mode possibly enabled for production code',
    re: /DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True|display_errors['"]?\s*[,=:]\s*(?:1|['"]?On)/g,
    fix: 'Disable debug mode outside local development; debug pages leak stack traces, paths, and sometimes allow code execution.',
    path: 'Gate debug on an environment variable → default it off → verify production config.'
  },
  {
    id: 'jwt-none-or-weak', severity: 'high', title: 'Weak or unverified JWT handling',
    re: /algorithms?\s*[:=]\s*\[?\s*['"]none['"]|jwt\.decode\([^)]*verify\s*=\s*False|verify_signature['"]?\s*:\s*False/gi,
    fix: 'Always verify JWT signatures with an explicit allowlist of strong algorithms (e.g. RS256/ES256). Never accept alg "none".',
    path: 'Pin accepted algorithms → verify signature and expiry on every request → rotate the signing key if "none" was ever accepted.'
  },
  {
    id: 'pickle-yaml-load', severity: 'high', title: 'Unsafe deserialization (pickle / yaml.load / unserialize)',
    re: /pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(|Marshal\.load/g,
    fix: 'Never deserialize untrusted data with pickle/Marshal/unserialize. Use JSON, or yaml.safe_load for YAML.',
    path: 'Trace where the serialized data originates → if it can come from users or the network, switch formats → yaml.load → yaml.safe_load.'
  }
];

function walk(dir, root, files, warnings) {
  if (files.length >= MAX_FILES) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
  catch { return; }
  for (const e of entries) {
    if (files.length >= MAX_FILES) { warnings.push(`File limit (${MAX_FILES}) reached; scan truncated.`); return; }
    const full = path.join(dir, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !e.name.startsWith('.cache')) walk(full, root, files, warnings);
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      const base = e.name.toLowerCase();
      if (CODE_EXTS.has(ext) || base === '.env' || base.startsWith('.env.') || base === 'dockerfile') {
        files.push(path.relative(root, full));
      }
    }
  }
}

function scanFile(root, rel) {
  const findings = [];
  const full = path.join(root, rel);
  let stat;
  try { stat = fs.statSync(full); } catch { return findings; }
  if (stat.size > MAX_FILE_BYTES) return findings;
  let text;
  try { text = fs.readFileSync(full, 'utf8'); } catch { return findings; }
  const ext = path.extname(rel).toLowerCase();
  const lineStarts = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') lineStarts.push(i + 1);

  const lineOf = (idx) => {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (lineStarts[mid] <= idx) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };

  for (const rule of RULES) {
    if (rule.exts && !rule.exts.includes(ext)) continue;
    rule.re.lastIndex = 0;
    let m, count = 0;
    while ((m = rule.re.exec(text)) !== null && count < 10) {
      count++;
      const line = lineOf(m.index);
      const lineText = text.slice(lineStarts[line - 1], text.indexOf('\n', lineStarts[line - 1]) === -1 ? text.length : text.indexOf('\n', lineStarts[line - 1]));
      // Skip obvious placeholder/example values for secret rules
      if (rule.id.startsWith('secret-') && /(example|placeholder|your[_-]?key|xxx|changeme|<.*>|dummy|sample|test[_-]?key)/i.test(lineText)) continue;
      findings.push({
        source: 'static',
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        file: rel,
        line,
        snippet: lineText.trim().slice(0, 200),
        fix: rule.fix,
        remediationPath: rule.path
      });
      if (rule.re.lastIndex === m.index) rule.re.lastIndex++;
    }
  }
  return findings;
}

function npmAudit(root) {
  const findings = [];
  const hasLock = fs.existsSync(path.join(root, 'package-lock.json'));
  if (!hasLock) return { findings, ran: false };
  try {
    let out;
    try {
      out = execFileSync('npm', ['audit', '--json', '--audit-level=low'], {
        cwd: root, timeout: 90000, maxBuffer: 20 * 1024 * 1024, encoding: 'utf8'
      });
    } catch (e) {
      // npm audit exits non-zero when vulnerabilities exist; the JSON is still on stdout
      out = e.stdout;
    }
    if (!out) return { findings, ran: false };
    const audit = JSON.parse(out);
    const vulns = audit.vulnerabilities || {};
    for (const [name, v] of Object.entries(vulns)) {
      const sevMap = { critical: 'critical', high: 'high', moderate: 'medium', low: 'low', info: 'low' };
      const via = (v.via || []).find(x => typeof x === 'object');
      findings.push({
        source: 'dependency',
        ruleId: 'npm-audit',
        severity: sevMap[v.severity] || 'low',
        title: `Vulnerable dependency: ${name} (${v.severity})`,
        file: 'package.json',
        line: null,
        snippet: via ? `${via.title || ''} ${via.url || ''}`.trim() : `Range: ${v.range}`,
        fix: v.fixAvailable
          ? (typeof v.fixAvailable === 'object'
              ? `Update ${v.fixAvailable.name} to ${v.fixAvailable.version}${v.fixAvailable.isSemVerMajor ? ' (major version bump — review breaking changes)' : ''}.`
              : 'Run `npm audit fix` to apply the available patch.')
          : 'No direct fix available yet — check for an alternative package or apply mitigations from the advisory.',
        remediationPath: 'Run `npm audit fix` → for majors, review the changelog and update intentionally → re-run the scan to confirm.'
      });
    }
    return { findings, ran: true };
  } catch {
    return { findings, ran: false };
  }
}

function detectStack(root) {
  const stack = [];
  const has = f => fs.existsSync(path.join(root, f));
  if (has('package.json')) stack.push('Node.js/JavaScript');
  if (has('requirements.txt') || has('pyproject.toml') || has('Pipfile')) stack.push('Python');
  if (has('Gemfile')) stack.push('Ruby');
  if (has('composer.json')) stack.push('PHP');
  if (has('go.mod')) stack.push('Go');
  if (has('Cargo.toml')) stack.push('Rust');
  if (has('pom.xml') || has('build.gradle') || has('build.gradle.kts')) stack.push('Java/Kotlin');
  if (has('Package.swift') || fs.readdirSync(root).some(f => f.endsWith('.xcodeproj'))) stack.push('Swift/iOS');
  if (has('pubspec.yaml')) stack.push('Flutter/Dart');
  if (has('Dockerfile')) stack.push('Docker');
  return stack;
}

function runStaticScan(root) {
  const warnings = [];
  const files = [];
  walk(root, root, files, warnings);
  let findings = [];
  for (const rel of files) findings = findings.concat(scanFile(root, rel));
  const audit = npmAudit(root);
  findings = findings.concat(audit.findings);
  return {
    filesScanned: files.length,
    files,
    stack: detectStack(root),
    npmAuditRan: audit.ran,
    warnings,
    findings
  };
}

module.exports = { runStaticScan, MAX_FILE_BYTES };
