'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { execFile } = require('node:child_process');
const path = require('node:path');
const { evaluateResponse, needsPreflight, runCheck } = require('../cors-compass.js');

const ORIGIN = 'https://app.example.com';
const base = { origin: ORIGIN, method: 'PUT', requestHeaders: ['authorization', 'content-type'], credentials: true };
const codes = (fs) => fs.map((f) => f.code);

test('preflight detection: simple vs non-simple', () => {
  assert.equal(needsPreflight('GET', []), false);
  assert.equal(needsPreflight('POST', ['content-type']), false);
  assert.equal(needsPreflight('PUT', []), true);
  assert.equal(needsPreflight('GET', ['authorization']), true);
});

test('missing ACAO is an error naming the console error', () => {
  const fs = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: {} });
  assert.ok(codes(fs).includes('acao-missing'));
  assert.ok(codes(fs).includes('credentials-missing'));
});

test('wildcard with credentials is an error', () => {
  const fs = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: { 'access-control-allow-origin': '*' } });
  assert.ok(codes(fs).includes('wildcard-credentials'));
});

test('wildcard without credentials is only info', () => {
  const fs = evaluateResponse({ ...base, credentials: false, phase: 'actual', status: 200, headers: { 'access-control-allow-origin': '*' } });
  assert.ok(codes(fs).includes('wildcard-ok'));
  assert.equal(fs.filter((f) => f.level === 'error').length, 0);
});

test('mismatched origin is an error', () => {
  const fs = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: { 'access-control-allow-origin': 'https://other.example.com', 'access-control-allow-credentials': 'true' } });
  assert.ok(codes(fs).includes('acao-mismatch'));
});

test('multiple ACAO values rejected', () => {
  const fs = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: { 'access-control-allow-origin': 'https://app.example.com, https://app.example.com' } });
  assert.ok(codes(fs).includes('acao-multiple'));
});

test('echoed origin without Vary warns', () => {
  const fs = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: { 'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true' } });
  assert.ok(codes(fs).includes('vary-missing'));
});

test('preflight redirect and 405 are errors', () => {
  assert.ok(codes(evaluateResponse({ ...base, phase: 'preflight', status: 301, headers: {} })).includes('preflight-redirect'));
  assert.ok(codes(evaluateResponse({ ...base, phase: 'preflight', status: 405, headers: {} })).includes('preflight-status'));
});

test('method and header allowlists enforced, safelisted exempt', () => {
  const fs = evaluateResponse({ ...base, phase: 'preflight', status: 204, headers: {
    'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin',
    'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'x-other',
  } });
  assert.ok(codes(fs).includes('method-not-allowed'));
  assert.ok(codes(fs).includes('header-not-allowed'));
  assert.equal(fs.filter((f) => f.code === 'header-not-allowed').length, 1); // content-type safelisted
});

test('fully correct preflight has no errors', () => {
  const fs = evaluateResponse({ ...base, phase: 'preflight', status: 204, headers: {
    'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin',
    'access-control-allow-methods': 'GET, PUT', 'access-control-allow-headers': 'authorization, content-type',
    'access-control-max-age': '86400',
  } });
  assert.equal(fs.filter((f) => f.level === 'error').length, 0);
});

test('wildcard methods/headers with credentials are errors', () => {
  const fs = evaluateResponse({ ...base, phase: 'preflight', status: 204, headers: {
    'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin',
    'access-control-allow-methods': '*', 'access-control-allow-headers': '*', 'access-control-max-age': 'soon',
  } });
  assert.ok(codes(fs).includes('methods-wildcard-credentials'));
  assert.ok(codes(fs).includes('headers-wildcard-credentials'));
  assert.ok(codes(fs).includes('max-age-invalid'));
});

test('missing max-age is info, expose-headers reported', () => {
  const fs = evaluateResponse({ ...base, phase: 'preflight', status: 204, headers: {
    'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin',
    'access-control-allow-methods': 'PUT', 'access-control-allow-headers': 'authorization',
  } });
  assert.ok(codes(fs).includes('max-age-missing'));
  const fs2 = evaluateResponse({ ...base, phase: 'actual', status: 200, headers: {
    'access-control-allow-origin': ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin',
    'access-control-expose-headers': 'x-total-count',
  } });
  assert.ok(codes(fs2).includes('expose-headers'));
});

function serve(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ s, url: new URL(`http://127.0.0.1:${s.address().port}/orders`) }));
  });
}

test('live check: broken server blocked, fixed server allowed', async () => {
  const broken = await serve((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (req.method === 'OPTIONS') { res.writeHead(405); res.end(); return; }
    res.writeHead(200); res.end('{}');
  });
  const r1 = await runCheck({ url: broken.url, origin: 'http://localhost:3000', method: 'PUT', headers: ['authorization'], credentials: true });
  assert.ok(r1.errors >= 3, `expected >=3 errors, got ${r1.errors}`);
  assert.ok(r1.score < 50);
  broken.s.close();

  const fixed = await serve((req, res) => {
    const o = req.headers.origin;
    res.setHeader('Access-Control-Allow-Origin', o);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, PUT');
      res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type');
      res.setHeader('Access-Control-Max-Age', '86400');
      res.writeHead(204); res.end(); return;
    }
    res.writeHead(200); res.end('{}');
  });
  const r2 = await runCheck({ url: fixed.url, origin: 'http://localhost:3000', method: 'PUT', headers: ['authorization', 'content-type'], credentials: true });
  assert.equal(r2.errors, 0);
  assert.equal(r2.score, 100);
  fixed.s.close();
});

test('CLI exit codes: 2 on bad usage, JSON parses', async () => {
  const cli = path.join(__dirname, '..', 'cors-compass.js');
  const run = (args) => new Promise((resolve) => {
    execFile(process.execPath, [cli, ...args], (err, stdout) => resolve({ code: err ? err.code : 0, stdout }));
  });
  assert.equal((await run(['not-a-url', '--origin', 'https://app.example.com'])).code, 2);
  assert.equal((await run(['https://api.example.com', '--origin', 'https://app.example.com/path'])).code, 2);
  const fixed = await serve((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Vary', 'Origin');
    res.writeHead(200); res.end('{}');
  });
  const ok = await run([String(fixed.url), '--origin', 'http://localhost:3000', '--json']);
  assert.equal(ok.code, 0);
  assert.equal(JSON.parse(ok.stdout).score, 100);
  fixed.s.close();
});
