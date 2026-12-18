# Fumbo Academy

Built-in lessons using the built-in labs. No account, no network:
start a lab, follow the steps, and Fumbo marks the lesson done when
the expected finding exists in your project.

List lessons and progress:

```sh
fumbo academy list
fumbo academy show xss-reflected
```

Or open the UI More tab. Labs bind 127.0.0.1 only.

## Lessons

1. **Reflected XSS in the shop search** (lab: shop, expected:
   reflected-xss). The search page echoes q into HTML without
   encoding. Fix: contextual output encoding plus a CSP.
2. **Error-based SQL injection** (lab: shop, expected: sqli-error).
   A single quote breaks the query; doubling it is the inert control.
   Fix: parameterized queries.
3. **Open redirect** (lab: shop, expected: open-redirect). Absolute
   and protocol-relative URLs both count. Fix: allowlist local paths.
4. **Path traversal and encoding bypasses** (lab: shop, expected:
   path-traversal). Compare plain, encoded and double-encoded
   variants. Fix: resolve inside an allowlisted directory after all
   decoding.
5. **IDOR, weak JWT and GraphQL introspection** (lab: api, expected:
   idor-hint). Authentication is not authorization; every object
   needs an ownership check.
6. **Session cookies and CSRF** (lab: auth, expected:
   form-no-csrf-hint). Cookies need Secure, HttpOnly and SameSite;
   state-changing forms need anti-CSRF tokens.
7. **Agent hunt with approval** (lab: shop, expected: reflected-xss).
   The planner ranks attacks; you approve what runs. Budget, scope
   and audit gate every request.

## Practice loop

```sh
fumbo lab serve shop
fumbo serve --scope 127.0.0.1
# UI: Labs tab start shop, crawl, Active scan, check score
fumbo lab score shop
fumbo academy list
```
