# CorsCompass Check

**"Access to fetch at 'https://api.example.com/orders' from origin 'https://app.example.com' has been blocked by CORS policy."**

Every full-stack developer has stared at that red console line. The API works in Postman, works in curl, and the browser still refuses — because CORS is the browser deciding whether your page may *read* the response, and the permission lives in a handful of `Access-Control-*` headers that are easy to get subtly wrong.

CorsCompass Check reproduces exactly what the browser evaluates — the `OPTIONS` preflight and the real response's headers — from your terminal, and tells you which rule failed and the precise fix, in order.

Zero dependencies. Node.js 18+. It never sends a write, a cookie, or a token: the preflight carries header **names** only, and the actual-response probe is a plain `GET`.

## Quick start

```bash
git clone https://github.com/Zaidiqbalkhan/cors-compass-check.git
cd cors-compass-check

node cors-compass.js https://api.example.com/orders \
  --origin https://app.example.com \
  --method PUT \
  --headers authorization,content-type \
  --credentials
```

- `--origin` — the page origin your frontend runs on (scheme + host + port, no path).
- `--method` — the method your `fetch()` uses (default `GET`).
- `--headers` — request header **names** your code sets. Never values.
- `--credentials` — add it when your fetch uses `credentials: 'include'`.
- `--json` for CI, `--strict` to fail on warnings too, `--timeout <ms>` per request.

Exit codes: `0` allowed, `1` blocked (or warnings under `--strict`), `2` bad usage / endpoint unreachable — so it drops straight into a deploy pipeline.

## Try it on the included demo API

```bash
node examples/demo-server.js broken        # wildcard *, OPTIONS unhandled
node cors-compass.js http://localhost:8787/orders \
  --origin http://localhost:3000 --method PUT \
  --headers authorization,content-type --credentials
# -> 7 errors, score 0/100, verdict BLOCKED, exit 1

node examples/demo-server.js fixed         # allowlist echo + proper preflight
# same check -> no findings, score 100/100, verdict ALLOWED, exit 0
```

## What it checks

1. **Preflight status** — `OPTIONS` must answer 2xx directly. A redirect (http→https, trailing slash) or a 401/405 from auth middleware means the real request never leaves the browser. A preflight carries no cookie or token, so handle it *before* auth.
2. **`Access-Control-Allow-Origin`** — present, single-valued, and either `*` (public, credential-free APIs only) or your exact origin. Scheme, host and port must match character for character.
3. **Wildcard + credentials** — `*` with `credentials: 'include'` is refused every time. Echo the concrete origin from an allowlist instead.
4. **`Access-Control-Allow-Credentials: true`** — without it the browser discards even a 200 response.
5. **Method and header allowlists** — your method and every non-safelisted header (`authorization`, `x-api-key`, …) must be listed; `*` does not count for credentialed requests.
6. **`Vary: Origin`** — echoed origins without it let a shared cache serve one origin's permission to another.
7. **`Access-Control-Max-Age`** — missing or non-numeric values mean a fresh preflight round trip on call after call.
8. **Exposed headers** — reports which extra response headers JavaScript may actually read; the rest read as `null`.

Every finding names the phase (preflight or actual response), explains why the browser blocks, and gives the fix. The score is 100 minus 25 per error and 8 per warning.

## Honest limits

- It grades the headers of the endpoint you point it at, from this machine. It cannot see browser-only behaviour such as third-party cookie policies, mixed-content blocking, or a service worker intercepting the call.
- The actual-response probe is a `GET`, so if your `PUT` handler returns different CORS headers than your `GET` handler, check that path too — the preflight half is exact either way.
- CORS is not authentication. A passing check means the browser may read the response; it says nothing about who should be allowed to call the API. Keep real auth on the server.

## Tests

```bash
node --test tests/test.js   # 14 tests, all passing
```

Covers preflight detection, every rule above (positive and negative), live broken/fixed servers, CLI exit codes and JSON output.

## License

MIT — see [LICENSE](LICENSE). Built by [Zaid Iqbal Khan](https://zaidiqbalkhan.netlify.app/) — I build any type of website and web app, in any technology the project needs, for clients worldwide. Also on [LinkedIn](https://www.linkedin.com/in/zaid-iqbal-khan/).

If this saved you a debugging session, a star helps other developers find it.
