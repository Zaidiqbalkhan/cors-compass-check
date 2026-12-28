'use strict';
/* Demo API for trying CorsCompass Check locally.
 *   node examples/demo-server.js broken   (default, port 8787)
 *   node examples/demo-server.js fixed
 * Then:
 *   node cors-compass.js http://localhost:8787/orders \
 *     --origin http://localhost:3000 --method PUT \
 *     --headers authorization,content-type --credentials
 */
const http = require('node:http');
const mode = process.argv[2] === 'fixed' ? 'fixed' : 'broken';
const port = Number(process.argv[3] || 8787);

const server = http.createServer((req, res) => {
  if (mode === 'fixed') {
    const origin = req.headers.origin || '';
    const allow = ['http://localhost:3000', 'https://app.example.com'];
    if (allow.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
      res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type');
      res.setHeader('Access-Control-Max-Age', '86400');
      res.writeHead(204); res.end(); return;
    }
  } else {
    // The classic broken setup: wildcard everywhere, OPTIONS unhandled.
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (req.method === 'OPTIONS') { res.writeHead(405); res.end('method not allowed'); return; }
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, mode }));
});
server.listen(port, () => console.log(`demo api (${mode}) on http://localhost:${port}/orders`));
