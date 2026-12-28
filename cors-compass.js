#!/usr/bin/env node
'use strict';
/*
 * CorsCompass Check — see exactly why a browser blocked your API call.
 * Zero dependencies. Sends one OPTIONS preflight (header NAMES only, never
 * values, cookies or tokens) plus one plain GET probe with your Origin,
 * then grades the Access-Control-* headers the way a browser would.
 */
const http = require('node:http');
const https = require('node:https');

const SAFELISTED_HEADERS = new Set([
  'accept', 'accept-language', 'content-language', 'content-type', 'range',
]);
const SIMPLE_METHODS = new Set(['GET', 'HEAD', 'POST']);

function parseList(value) {
  if (!value) return [];
  return String(value).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function needsPreflight(method, headers) {
  if (!SIMPLE_METHODS.has(method.toUpperCase())) return true;
  return headers.some((h) => !SAFELISTED_HEADERS.has(h.toLowerCase()));
}

/* Grade one response's CORS headers. Pure function — unit tested. */
function evaluateResponse({ phase, status, headers, origin, method, requestHeaders, credentials }) {
  const findings = [];
  const add = (level, code, message, fix) => findings.push({ level, code, phase, message, fix });
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);

  if (phase === 'preflight') {
    if (status >= 300 && status < 400) {
      add('error', 'preflight-redirect',
        `Preflight answered ${status} (redirect). Browsers do not follow redirects on preflight.`,
        'Answer OPTIONS directly with 204 on the final URL; fix http->https or trailing-slash redirects before the CORS layer.');
    } else if (status < 200 || status >= 300) {
      add('error', 'preflight-status',
        `Preflight answered ${status}, not 2xx. The real request never leaves the browser.`,
        'Handle OPTIONS before auth middleware (a preflight carries no cookie or token) and return 204.');
    }
  }

  const acao = h['access-control-allow-origin'];
  if (!acao) {
    add('error', 'acao-missing',
      `No Access-Control-Allow-Origin on the ${phase} response. This is the exact "blocked by CORS policy" console error.`,
      `Add Access-Control-Allow-Origin: ${origin} (echo an allowlisted origin), on error responses too, not only success.`);
  } else if (acao.includes(',')) {
    add('error', 'acao-multiple',
      `Access-Control-Allow-Origin has multiple values ("${acao}"). Browsers reject that outright.`,
      'A proxy and the app are probably both adding the header. Keep it in exactly one layer.');
  } else if (acao.trim() === '*') {
    if (credentials) {
      add('error', 'wildcard-credentials',
        'Access-Control-Allow-Origin is * but the request uses credentials. Browsers refuse that combination.',
        `Echo the concrete origin (${origin}) from an allowlist and send Access-Control-Allow-Credentials: true.`);
    } else {
      add('info', 'wildcard-ok',
        'Access-Control-Allow-Origin is *. Fine for a public, credential-free API.',
        'Switch to an allowlist the day cookies or Authorization enter the picture.');
    }
  } else if (acao.trim() !== origin) {
    add('error', 'acao-mismatch',
      `Access-Control-Allow-Origin is "${acao.trim()}", not your origin "${origin}". Scheme, host and port must match character for character.`,
      'Compare the allowlist entry with the real page origin — http vs https and a different port are different origins.');
  } else if (!parseList(h['vary']).includes('origin')) {
    add('warning', 'vary-missing',
      'Origin is echoed but Vary: Origin is missing. A shared cache can serve one origin\'s permission to another.',
      'Add Vary: Origin (and Vary: Access-Control-Request-Headers on preflight).');
  }

  if (credentials && (h['access-control-allow-credentials'] || '').trim().toLowerCase() !== 'true') {
    add('error', 'credentials-missing',
      'Request uses credentials but Access-Control-Allow-Credentials: true is missing, so the browser discards even a 200 response.',
      'Send Access-Control-Allow-Credentials: true with a concrete echoed origin, never *.');
  }

  if (phase === 'preflight') {
    const methods = parseList(h['access-control-allow-methods']).map((m) => m.toUpperCase());
    if (!methods.length) {
      add('error', 'methods-missing',
        'Preflight has no Access-Control-Allow-Methods.',
        `List the methods the API accepts, including ${method.toUpperCase()}.`);
    } else if (methods.includes('*') && credentials) {
      add('error', 'methods-wildcard-credentials',
        'Access-Control-Allow-Methods is * with credentials — not accepted for credentialed requests.',
        'List methods explicitly when credentials are used.');
    } else if (!methods.includes('*') && !methods.includes(method.toUpperCase())) {
      add('error', 'method-not-allowed',
        `Method ${method.toUpperCase()} is not in Access-Control-Allow-Methods (${methods.join(', ')}).`,
        `Add ${method.toUpperCase()} to the allowed methods.`);
    }

    const allowedHeaders = parseList(h['access-control-allow-headers']);
    for (const req of requestHeaders) {
      const name = req.toLowerCase();
      if (SAFELISTED_HEADERS.has(name)) continue;
      if (allowedHeaders.includes('*') && credentials) {
        add('error', 'headers-wildcard-credentials',
          `Access-Control-Allow-Headers is * with credentials, so "${name}" is still refused.`,
          'List request headers explicitly when credentials are used.');
      } else if (!allowedHeaders.includes('*') && !allowedHeaders.includes(name)) {
        add('error', 'header-not-allowed',
          `Request header "${name}" is not in Access-Control-Allow-Headers. Console wording: "Request header field ${name} is not allowed".`,
          `Add ${name} to Access-Control-Allow-Headers.`);
      }
    }

    const maxAge = h['access-control-max-age'];
    if (maxAge === undefined) {
      add('info', 'max-age-missing',
        'No Access-Control-Max-Age: the browser re-runs preflight often, adding a round trip to calls.',
        'Set Access-Control-Max-Age (for example 86400) once the policy is stable.');
    } else if (!/^\d+$/.test(maxAge.trim())) {
      add('warning', 'max-age-invalid',
        `Access-Control-Max-Age "${maxAge}" is not a number of seconds; browsers ignore it.`,
        'Use plain seconds, for example 86400.');
    }
  }

  if (phase === 'actual' && h['access-control-expose-headers']) {
    add('info', 'expose-headers',
      `Script may read these extra response headers: ${h['access-control-expose-headers']}.`,
      'Anything not listed here (besides the CORS-safelisted response headers) reads as null in JavaScript.');
  }
  return findings;
}

function requestOnce(url, { method, headers, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, { method, headers, timeout: timeoutMs }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
    });
    req.on('timeout', () => req.destroy(new Error(`timed out after ${timeoutMs}ms`)));
    req.on('error', reject);
    req.end();
  });
}

async function runCheck({ url, origin, method = 'GET', headers = [], credentials = false, timeoutMs = 8000 }) {
  const findings = [];
  const probes = [];
  if (needsPreflight(method, headers)) {
    const preHeaders = {
      Origin: origin,
      'Access-Control-Request-Method': method.toUpperCase(),
    };
    const nonSafe = headers.filter((x) => !SAFELISTED_HEADERS.has(x.toLowerCase()));
    if (nonSafe.length) preHeaders['Access-Control-Request-Headers'] = nonSafe.join(', ');
    const pre = await requestOnce(url, { method: 'OPTIONS', headers: preHeaders, timeoutMs });
    probes.push({ phase: 'preflight', status: pre.status });
    findings.push(...evaluateResponse({
      phase: 'preflight', status: pre.status, headers: pre.headers,
      origin, method, requestHeaders: headers, credentials,
    }));
  }
  // Plain GET probe: checks the real response's Allow-Origin without ever
  // sending a write, a cookie or a token.
  const actual = await requestOnce(url, { method: 'GET', headers: { Origin: origin }, timeoutMs });
  probes.push({ phase: 'actual', status: actual.status });
  findings.push(...evaluateResponse({
    phase: 'actual', status: actual.status, headers: actual.headers,
    origin, method, requestHeaders: headers, credentials,
  }));
  const errors = findings.filter((f) => f.level === 'error').length;
  const warnings = findings.filter((f) => f.level === 'warning').length;
  const score = Math.max(0, 100 - errors * 25 - warnings * 8);
  return { url: String(url), origin, method: method.toUpperCase(), credentials, probes, findings, errors, warnings, score };
}

function printReport(r) {
  console.log(`CorsCompass Check — ${r.method} ${r.url}`);
  console.log(`Origin: ${r.origin}${r.credentials ? '  (credentials: include)' : ''}`);
  for (const p of r.probes) console.log(`  ${p.phase}: HTTP ${p.status}`);
  if (!r.findings.length) console.log('\nNo findings. A browser would let this call through.');
  for (const f of r.findings) {
    const tag = f.level === 'error' ? 'ERROR' : f.level === 'warning' ? 'WARN ' : 'INFO ';
    console.log(`\n[${tag}] (${f.phase}) ${f.message}`);
    console.log(`       Fix: ${f.fix}`);
  }
  console.log(`\nScore: ${r.score}/100  (${r.errors} error(s), ${r.warnings} warning(s))`);
  console.log(r.errors
    ? 'Verdict: BLOCKED — a browser would stop this call. Fix the errors above, in order.'
    : 'Verdict: ALLOWED — preflight and response headers pass the browser checks.');
}

function usage() {
  console.log(`Usage:
  node cors-compass.js <api-url> --origin <page-origin> [options]

Options:
  --method <verb>       Method your fetch() uses (default GET)
  --headers <a,b>       Request header NAMES your code sets (never values)
  --credentials         Your fetch uses credentials: 'include'
  --json                Machine-readable output for CI
  --strict              Exit 1 on warnings too
  --timeout <ms>        Per-request timeout (default 8000)

Example:
  node cors-compass.js https://api.example.com/orders \\
    --origin https://app.example.com --method PUT \\
    --headers authorization,content-type --credentials`);
}

async function main(argv) {
  const args = argv.slice(2);
  if (!args.length || args.includes('--help') || args.includes('-h')) { usage(); return args.length ? 0 : 2; }
  const opts = { method: 'GET', headers: [], credentials: false, json: false, strict: false, timeoutMs: 8000 };
  let urlRaw = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--origin') opts.origin = args[++i];
    else if (a === '--method') opts.method = args[++i];
    else if (a === '--headers') opts.headers = parseList(args[++i]);
    else if (a === '--credentials') opts.credentials = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--strict') opts.strict = true;
    else if (a === '--timeout') opts.timeoutMs = Number(args[++i]);
    else if (!a.startsWith('--') && !urlRaw) urlRaw = a;
    else { console.error(`Unknown argument: ${a}`); usage(); return 2; }
  }
  let url;
  try { url = new URL(urlRaw); } catch { console.error(`Not a valid URL: ${urlRaw}`); return 2; }
  if (!opts.origin || !/^https?:\/\/[^/]+$/.test(opts.origin)) {
    console.error('--origin must be a bare origin like https://app.example.com (scheme + host + optional port, no path).');
    return 2;
  }
  if (!opts.method || !/^[A-Za-z]+$/.test(opts.method)) { console.error('Invalid --method.'); return 2; }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) { console.error('Invalid --timeout.'); return 2; }
  try {
    const result = await runCheck({ url, ...opts });
    if (opts.json) console.log(JSON.stringify(result, null, 2));
    else printReport(result);
    if (result.errors) return 1;
    if (opts.strict && result.warnings) return 1;
    return 0;
  } catch (err) {
    console.error(`Could not reach ${url}: ${err.message}`);
    console.error('Check the URL is up and reachable from this machine; CORS headers cannot be graded on a dead endpoint.');
    return 2;
  }
}

if (require.main === module) {
  main(process.argv).then((code) => { process.exitCode = code; });
}
module.exports = { evaluateResponse, needsPreflight, parseList, runCheck };
