// This service is local-only. A launch token establishes an HttpOnly session;
// the token is never accepted in URLs or on ordinary data endpoints.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SESSION_MS = 8 * 60 * 60 * 1000;
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const READS = new Set(['GET', 'HEAD', 'OPTIONS']);

function createAccess({ port, env = process.env, now = Date.now }) {
  const configured = env.DASHBOARD_ACCESS_TOKEN;
  if (configured !== undefined && (typeof configured !== 'string' || configured.trim().length < 32)) {
    throw new Error('DASHBOARD_ACCESS_TOKEN must contain at least 32 characters.');
  }
  const launchToken = configured === undefined ? crypto.randomBytes(32).toString('base64url') : configured.trim();
  const cookieName = `dashboard_session_${port}`;
  const sessions = new Map();
  const roots = String(env.DASHBOARD_ALLOWED_ROOTS || '').split(path.delimiter).filter(Boolean).map(root => {
    const real = fs.realpathSync(root);
    if (!fs.statSync(real).isDirectory()) throw new Error('An allowed source root is not a directory.');
    return real;
  });
  const reject = (res, status, error) => res.status(status).json({ error });

  function requestBoundary(req, res, next) {
    if (!LOOPBACK.has(req.socket?.remoteAddress)) return reject(res, 403, 'Local connections only.');
    const host = req.headers.host;
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) return reject(res, 403, 'Untrusted request host.');
    const origin = req.headers.origin;
    if (origin !== undefined && origin !== `http://${host}`) return reject(res, 403, 'Untrusted request origin.');
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') return reject(res, 403, 'Cross-origin requests are refused.');
    if (!READS.has(req.method) && !origin) return reject(res, 403, 'A same-origin request is required.');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  }

  function sessionId(req) {
    const cookies = String(req.headers.cookie || '').split(';').map(value => value.trim());
    const mine = cookies.filter(value => value.startsWith(`${cookieName}=`));
    if (mine.length !== 1) return null;
    const id = mine[0].slice(cookieName.length + 1);
    return /^[A-Za-z0-9_-]{43}$/.test(id) ? id : null;
  }

  function requireSession(req, res, next) {
    const id = sessionId(req);
    const expires = id && sessions.get(id);
    if (!expires || expires <= now()) {
      if (id) sessions.delete(id);
      return reject(res, 401, 'Open the sign-in link printed by the running dashboard.');
    }
    next();
  }

  function openSession(req, res) {
    const authorization = req.headers.authorization;
    const supplied = typeof authorization === 'string' && authorization.startsWith('Bearer ')
      ? authorization.slice(7) : '';
    const expected = Buffer.from(launchToken);
    const actual = Buffer.from(supplied);
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      return reject(res, 401, 'Invalid dashboard sign-in token.');
    }
    const previous = sessionId(req);
    if (previous) sessions.delete(previous);
    for (const [id, expiry] of sessions) if (expiry <= now()) sessions.delete(id);
    if (sessions.size >= 16) sessions.delete(sessions.keys().next().value);
    const id = crypto.randomBytes(32).toString('base64url');
    sessions.set(id, now() + SESSION_MS);
    // HTTPS-only prefixes/Secure are not used for this HTTP-loopback service.
    res.setHeader('Set-Cookie', `${cookieName}=${id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`);
    res.json({ ok: true });
  }

  function closeSession(req, res) {
    const id = sessionId(req);
    if (id) sessions.delete(id);
    res.setHeader('Set-Cookie', `${cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
    res.json({ ok: true });
  }

  function authorizeLocalRoot(input) {
    if (typeof input !== 'string' || !input.trim()) throw new Error('A source folder is required.');
    const expanded = input.trim().replace(/^~(?=\/|$)/, env.HOME || '~');
    const real = fs.realpathSync(expanded);
    if (!fs.statSync(real).isDirectory()) throw new Error('The source folder is not a directory.');
    const allowed = roots.some(root => {
      const rel = path.relative(root, real);
      return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
    });
    if (!allowed) throw new Error('Source folder is outside DASHBOARD_ALLOWED_ROOTS.');
    return real;
  }

  return { requestBoundary, requireSession, openSession, closeSession, authorizeLocalRoot,
    signInUrl: `http://127.0.0.1:${port}/#token=${encodeURIComponent(launchToken)}` };
}

module.exports = { createAccess };
