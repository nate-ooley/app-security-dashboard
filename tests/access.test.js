const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { createAccess } = require('../lib/access');

const token = 'synthetic-access-token-for-tests-only-12345';
const port = 3000;
function request(overrides = {}) {
  return { method: 'GET', socket: { remoteAddress: '127.0.0.1' }, headers: { host: `127.0.0.1:${port}` }, ...overrides };
}
function response() {
  return { code: 200, headers: {}, status(code) { this.code = code; return this; },
    json(body) { this.body = body; return this; }, setHeader(k, v) { this.headers[k] = v; } };
}
function fixture(env = {}, now) {
  return createAccess({ port, env: { DASHBOARD_ACCESS_TOKEN: token, ...env }, now });
}
function boundary(access, req) {
  const res = response(); let passed = false;
  access.requestBoundary(req, res, () => { passed = true; });
  return { res, passed };
}
function signedIn(access) {
  const req = request({ method: 'POST', headers: { host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000', authorization: `Bearer ${token}` } });
  const result = boundary(access, req); assert.equal(result.passed, true);
  access.openSession(req, result.res);
  assert.equal(result.res.code, 200);
  return result.res.headers['Set-Cookie'].split(';')[0];
}

test('local requests still require a session before reading reports', () => {
  const access = fixture(); const res = response(); let passed = false;
  access.requireSession(request(), res, () => { passed = true; });
  assert.equal(passed, false); assert.equal(res.code, 401);
});

for (const remoteAddress of ['192.0.2.10', '10.0.0.2', '::ffff:192.0.2.10']) {
  test(`refuses a nonlocal socket ${remoteAddress}`, () => {
    const result = boundary(fixture(), request({ socket: { remoteAddress } }));
    assert.equal(result.passed, false); assert.equal(result.res.code, 403);
  });
}
for (const host of ['attacker.example:3000','localhost.attacker.example:3000','127.0.0.1:4000','127.0.0.1:3000@attacker.example']) {
  test(`refuses untrusted Host ${host}`, () => {
    assert.equal(boundary(fixture(), request({ headers: { host } })).res.code, 403);
  });
}
test('rejects foreign Origin and same-site different-port requests', () => {
  for (const headers of [
    { host: '127.0.0.1:3000', origin: 'https://attacker.example' },
    { host: '127.0.0.1:3000', origin: 'http://127.0.0.1:4000' },
    { host: '127.0.0.1:3000', 'sec-fetch-site': 'same-site' },
    { host: '127.0.0.1:3000', 'sec-fetch-site': 'cross-site' },
  ]) assert.equal(boundary(fixture(), request({ headers })).res.code, 403);
});
test('mutations require a matching Origin even with a session', () => {
  const access = fixture(); const cookie = signedIn(access);
  const result = boundary(access, request({ method: 'POST', headers: { host: '127.0.0.1:3000', cookie } }));
  assert.equal(result.passed, false); assert.equal(result.res.code, 403);
});
test('valid launch token creates a private session; launch token alone cannot read APIs', () => {
  const access = fixture(); const cookie = signedIn(access);
  let passed = false; const res = response();
  access.requireSession(request({ headers: { host: '127.0.0.1:3000', cookie } }), res, () => { passed = true; });
  assert.equal(passed, true);
  const noSession = response();
  access.requireSession(request({ headers: { host: '127.0.0.1:3000', authorization: `Bearer ${token}` } }), noSession, () => assert.fail('Token granted API access'));
  assert.equal(noSession.code, 401);
  const sessionRes = response();
  access.openSession(request({ headers: { authorization: `Bearer ${token}` } }), sessionRes);
  assert.match(sessionRes.headers['Set-Cookie'], /HttpOnly; SameSite=Strict; Path=\/; Max-Age=28800/);
});
test('incorrect tokens and expired or duplicate session cookies are rejected', () => {
  let now = 1_000; const access = fixture({}, () => now);
  const bad = response(); access.openSession(request({ headers: { authorization: 'Bearer invalid' } }), bad);
  assert.equal(bad.code, 401);
  const cookie = signedIn(access);
  const duplicate = response(); access.requireSession(request({ headers: { cookie: `${cookie}; ${cookie}` } }), duplicate, () => assert.fail('duplicate accepted'));
  assert.equal(duplicate.code, 401);
  now += 8 * 3600e3 + 1;
  const expired = response(); access.requireSession(request({ headers: { cookie } }), expired, () => assert.fail('expired accepted'));
  assert.equal(expired.code, 401);
});
test('logout revokes the exact session', () => {
  const access = fixture(); const cookie = signedIn(access); const res = response();
  access.closeSession(request({ headers: { cookie } }), res);
  const denied = response(); access.requireSession(request({ headers: { cookie } }), denied, () => assert.fail('revoked accepted'));
  assert.equal(denied.code, 401); assert.match(res.headers['Set-Cookie'], /Max-Age=0/);
});
test('source paths must be canonical descendants of explicit allowed roots', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dashboard-access-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const allowed = path.join(root, 'allowed'); const sibling = path.join(root, 'allowed-other');
  fs.mkdirSync(allowed); fs.mkdirSync(path.join(allowed, 'app')); fs.mkdirSync(sibling);
  fs.symlinkSync(sibling, path.join(allowed, 'escape'));
  const access = fixture({ DASHBOARD_ALLOWED_ROOTS: allowed });
  assert.equal(access.authorizeLocalRoot(path.join(allowed, 'app')), fs.realpathSync(path.join(allowed, 'app')));
  assert.throws(() => access.authorizeLocalRoot(sibling), /outside/);
  assert.throws(() => access.authorizeLocalRoot(path.join(allowed, '..', 'allowed-other')), /outside/);
  assert.throws(() => access.authorizeLocalRoot(path.join(allowed, 'escape')), /outside/);
  assert.throws(() => fixture().authorizeLocalRoot(allowed), /outside/);
});
test('all API data/settings/scan handlers are behind session auth; listener binds loopback', () => {
  const filename = path.join(__dirname, '../server.js'); const code = fs.readFileSync(filename, 'utf8');
  const stack = []; let listener;
  const app = { use(...args) { stack.push({ method: 'USE', args }); },
    post(...args) { stack.push({ method:'POST',args }); }, get(...args) { stack.push({ method:'GET',args }); },
    delete(...args) { stack.push({ method:'DELETE',args }); }, listen(...args) { listener = args; } };
  function express() { return app; }
  express.json = () => function json() {};
  express.static = () => function staticFiles() {};
  const access = fixture();
  const stubs = { express, fs, path, crypto: require('node:crypto'), child_process: {},
    './lib/store': { load: () => ({ apps: [], settings: {} }) }, './lib/scanner': {}, './lib/ai': {},
    './lib/access': { createAccess: () => access } };
  vm.runInNewContext(code, { require(n) { assert.ok(n in stubs, n); return stubs[n]; }, __dirname:path.dirname(filename),process:{env:{}},console });
  assert.equal(stack[0].args[0], access.requestBoundary);
  const gate = stack.findIndex(entry => entry.method === 'USE' && entry.args[0] === '/api');
  assert.equal(stack[gate].args[1], access.requireSession);
  for (const entry of stack.filter(entry => ['POST','GET','DELETE'].includes(entry.method) && entry.args[0] !== '/api/session')) {
    assert.ok(stack.indexOf(entry) > gate, `Unprotected ${entry.args[0]}`);
  }
  assert.deepEqual(listener.slice(0, 2), [3000, '127.0.0.1']);
});
test('weak configured launch tokens fail startup', () => {
  assert.throws(() => fixture({ DASHBOARD_ACCESS_TOKEN: '' }), /at least 32/);
  assert.throws(() => fixture({ DASHBOARD_ACCESS_TOKEN: 'short' }), /at least 32/);
});

test('real Express HTTP path enforces report, settings, mutation and source-root access', async t => {
  const express = require('express');
  const http = require('node:http');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dashboard-http-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const allowed = path.join(root, 'allowed'); const outside = path.join(root, 'outside');
  fs.mkdirSync(allowed); fs.mkdirSync(outside); fs.symlinkSync(outside, path.join(allowed, 'escape'));
  const access = fixture({ DASHBOARD_ALLOWED_ROOTS: allowed });
  const app = express(); let server;
  const originalListen = app.listen;
  app.listen = (...args) => {
    assert.equal(args[0], 3000); assert.equal(args[1], '127.0.0.1');
    server = originalListen.call(app, 0, '127.0.0.1');
    return server;
  };
  function fakeExpress() { return app; }
  fakeExpress.json = express.json; fakeExpress.static = express.static;
  const filename = path.join(__dirname, '../server.js');
  const db = { apps: [], settings: {} };
  const stubs = { express:fakeExpress, fs, path, crypto:require('node:crypto'), child_process:{},
    './lib/access': { createAccess: () => access }, './lib/store': { load: () => db, save() {} },
    './lib/scanner': { runStaticScan() { assert.fail('No scan is authorized by this test'); } },
    './lib/ai': { runAiAudit() { assert.fail('No AI call is authorized by this test'); } } };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), { require(n) { assert.ok(n in stubs,n); return stubs[n]; },
    __dirname:path.dirname(filename), process:{env:{}}, console:{log(){}} });
  t.after(() => new Promise(resolve => server.close(resolve)));
  await new Promise((resolve,reject) => { server.once('listening',resolve); server.once('error',reject); });
  async function call(method, url, headers = {}, body) {
    return new Promise((resolve,reject) => {
      const req = http.request({ hostname:'127.0.0.1',port:server.address().port,path:url,method,
        headers:{ host:'127.0.0.1:3000',...headers } }, res => {
        let data = ''; res.setEncoding('utf8'); res.on('data',x => {data+=x;});
        res.on('end',() => resolve({status:res.statusCode,headers:res.headers,body:JSON.parse(data)}));
      });
      req.on('error',reject); if(body) req.write(JSON.stringify(body)); req.end();
    });
  }
  for (const url of ['/api/apps','/api/apps/synthetic/report','/api/settings']) assert.equal((await call('GET',url)).status,401);
  for (const url of ['/api/apps','/api/apps/synthetic/scan','/api/settings']) {
    assert.equal((await call('POST',url,{origin:'http://127.0.0.1:3000','content-type':'application/json'},{})).status,401);
  }
  assert.equal((await call('GET','/api/apps',{host:'attacker.example:3000'})).status,403);
  const signIn = await call('POST','/api/session',{origin:'http://127.0.0.1:3000',authorization:`Bearer ${token}`});
  assert.equal(signIn.status,200);
  const cookie = signIn.headers['set-cookie'][0].split(';')[0];
  assert.equal((await call('GET','/api/apps',{cookie})).status,200);
  assert.equal((await call('POST','/api/settings',{cookie,origin:'https://attacker.example','content-type':'application/json'},{})).status,403);
  const headers = {cookie,origin:'http://127.0.0.1:3000','content-type':'application/json'};
  for (const location of [outside,path.join(allowed,'escape')]) {
    assert.equal((await call('POST','/api/apps',headers,{name:'Synthetic',type:'local',location})).status,400);
  }
  const added = await call('POST','/api/apps',headers,{name:'Synthetic',type:'local',location:allowed});
  assert.equal(added.status,200); assert.equal(db.apps.length,1);
  assert.equal((await call('GET',`/api/apps/${added.body.id}/report`)).status,401);
  assert.equal((await call('GET',`/api/apps/${added.body.id}/report`,{cookie})).status,200);
});

async function frontend({ hash = '', denied = false }) {
  const events = []; const elements = new Map();
  const element = selector => {
    if (!elements.has(selector)) elements.set(selector, { classList:{add(){},remove(){},toggle(){}},addEventListener(){},textContent:'',disabled:false });
    return elements.get(selector);
  };
  const code = fs.readFileSync(path.join(__dirname,'../public/app.js'),'utf8');
  await vm.runInNewContext(code, {
    URLSearchParams, window:{ location:{hash,pathname:'/',search:''} },
    document:{ querySelector:element,querySelectorAll:()=>[] },
    history:{replaceState(...args) {events.push({type:'history',args});}},
    async fetch(url, options) {
      events.push({type:'fetch',url,options});
      return {ok:!denied,json:async()=>denied?{error:'Open the sign-in link printed by the running dashboard.'}:url==='/api/session'?{ok:true}:[]};
    },setInterval(){assert.fail('No scanning app in fixture');},clearInterval(){}
  });
  return {events,elements};
}
test('frontend exchanges fragment token once, removes it before requests, then loads apps', async () => {
  const {events} = await frontend({hash:`#token=${token}`});
  assert.equal(events[0].type,'history'); assert.equal(events[0].args[2],'/');
  assert.equal(events[1].url,'/api/session'); assert.equal(events[1].options.method,'POST');
  assert.equal(events[1].options.headers.Authorization,`Bearer ${token}`);
  assert.equal(events[2].url,'/api/apps');
  assert.equal(events[2].options,undefined);
  assert.ok(events.filter(e=>e.type==='fetch').every(e=>!e.url.includes(token)));
});
test('refreshing a signed-in page does not need the launch fragment again', async () => {
  const {events} = await frontend({hash:''});
  assert.equal(events.length,1); assert.equal(events[0].url,'/api/apps');
});
test('unsigned or expired frontend session shows the local sign-in instruction', async () => {
  const {elements} = await frontend({denied:true});
  assert.equal(elements.get('#btn-add').disabled,true);
  assert.equal(elements.get('#btn-settings').disabled,true);
  assert.match(elements.get('#access-message').textContent,/sign-in link/);
});
