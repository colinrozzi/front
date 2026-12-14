# front

The front of a host (colinrozzi/host): one Theater actor that owns :443 and :80, terminates TLS, routes requests by host and path to the services root runs, and checks colin's login before private routes. It replaces Caddy's job on server3. A package started by root from a reviewed manifest; see host's PLAN.md. Design: the field document doc/front-v0 (experiment ticket 0309).

## v0: routes and colin's login

`front.wisp` is the whole package. Root starts it twice from the same wasm:

- **front** (`arg mode front`): listens with the tcp block's `server_tls`, so every connection is TLS before the front reads a byte. It routes by host and path to `127.0.0.1:<port>`.
- **redirect** (`arg mode redirect`): plain HTTP. It answers 308 to `https://<host><path>` for the routes' hosts and nothing else, with one exception: with `arg acme PORT`, a `GET /.well-known/acme-challenge/<token>` for a routes' host (the token base64url, no query) is proxied to `127.0.0.1:PORT`, the ACME client's HTTP-01 listener, so certificates can renew while the front holds :80. `arg acme -` proxies nothing. (One actor can't serve TLS and plain HTTP: `server_tls` covers the whole tcp block.)

**Args, all required** (a start file can't test for a missing one):
- `mode`;
- `listen`;
- `max-clients`: connections at once from all sources, 1 to 4096 (past it, 503 and closed);
- `routes` (a count, 1-24);
- `route-1` .. `route-<routes>`, each `HOST PREFIX PORT ACCESS [HEADER,HEADER...]`.
- in redirect mode, `acme` (a port, or `-`).

The longest matching prefix of the request's host wins, matching only at a `/`. `ACCESS` is `public` or `private`. Once any route is private, two more args are required: `session-key` (the public half of login.wisp's signing key, hex) and `not-before` (seconds; sessions issued earlier are refused, `0` for none).

**What passes to a service:**
- the method, the path and query as sent, and the client's headers;
- `Cookie` and `Authorization` only if the route names them.

**From a service, only where its route names them:** `Set-Cookie` and `Clear-Site-Data` (the login's routes: `HOST /login PORT public Set-Cookie,Clear-Site-Data`, and the same for `/logout`). Every other route's service can't set, delete or plant a cookie, or clear the site's storage, on colin's origin, since its package may ship unreviewed (lux 89e9d43a). It can't forge `__Host-front` (signed), but without this it could delete it, or plant a cookie the login or a later service trusts. The route decides, never anything the service sends.

**What never passes:**
- hop-by-hop headers;
- `Host`, which the front sets from the route;
- `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `X-Front-*` from the client.

The front sets `X-Forwarded-Proto: https`, `X-Forwarded-For` (the peer) and `X-Forwarded-Host` itself.

**The front's Content-Security-Policy, on every response** (lux, experiment 0354): the pages behind the front share one origin, the one holding colin's session cookie, and their packages may ship on merge to main without a person reading them. So every response the front sends, proxied or its own (errors, redirects, 303 to /login), carries one fixed policy, and a service's own `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers never pass:

```
default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

It is the union of what the pages behind it set themselves at 2026-12-13 (field-view's, tree-view's and the login's, each `default-src 'none'`, no inline script or style): `img-src 'self'` is the tree's and `form-action 'self'` the login's. No page may load from another host, run inline script, or be framed. To read the policy off, the front reads each service's response head (at most 32 KiB, within the first-byte deadline), checks it as it checks a request's (a token name, no folding, no control byte; else 502), and rebuilds it: lines split on LF and sent on with CRLF, so a browser parses only the lines the front checked. The body is relayed as it arrives. A service that closes without a head gets 502. What a CSP can't stop: a page's own script navigating the browser away with what it read (no CSP restricts navigation), so a page behind the front is trusted with what its route serves.

**HTTP:** HTTP/1.1, one request per connection both ways (`Connection: close`). The response is relayed as it arrives, so SSE streams. Request bodies take Content-Length only (chunked: 411), at most 1 MiB (413).

**Limits:**

| What | Limit | Answer |
|---|---|---|
| The head (request line and headers) | 16 KiB, 100 headers | 431 |
| The head's time | 10 s | 408 |
| The body's time | 30 s | 408 |
| The service's first byte | 30 s | 504 |
| Between response chunks | 120 s | closed |
| Connections from one source (IPv6: one /64) | 16 at once | 503 |
| Connections from all sources | `max-clients` at once | 503 |
| Connecting to a service | `connect_timeout_secs` = 1 in the manifest | 502 |

**The 1 s connect deadline matters:** the front's one handler waits on the connect, so a stuck service delays every client by that much. It needs theater #276 in the theater-repl the package runs on (v0.1.66+).

**Refused with 400:**
- a header name that isn't an RFC 9110 token, so `Cookie :`, a tab or a CR can't be trimmed into a real header upstream;
- folded header lines;
- paths with `..`, `//`, `\`, control bytes, or an encoded slash, dot, backslash or NUL (`%2f %2e %5c %00`), since routing matches the raw path and a service decodes it. Only the path part is checked, so an encoded query passes. An unknown host gets 421, and no route 404. Errors are fixed text, never an echo of the request.

**Private routes:**
- **The session:** the request needs a valid `__Host-front` cookie. The front verifies its ed25519 signature against `session-key`, and checks that the host is this one, the expiry is ahead and it was issued no earlier than `not-before`.
- **Without one:** a GET or HEAD gets 303 to `/login`, anything else 401.
- **CSRF:** a non-GET must carry `Sec-Fetch-Site: same-origin` or `Origin: https://<host>`, else 403.
- **What the service gets:** `X-Front-User: colin` (any client-sent `X-Front-*` is dropped). It never gets the session cookie, even when its route passes `Cookie`.

## login.wisp

colin's login, its own package, so the public front holds no keys (lux). It listens on loopback only, and the front routes `/login` and `/logout` to it.

- **GET /login:** the form.
- **POST /login:**
  - the password is checked with `scrypt-check` against `<dir>/hash`;
  - the code with `totp-check` (the key handler: the TOTP secret never enters the actor), and it must be a step later than `<dir>/totp-last`, which is then stored durably, so a code works once;
  - on success: 303 to `after-login` with `__Host-front=v1.<issued>.<expiry>.<nonce>.<sig>`, signed by the key handler over `front-session v1\n<host>\n<issued>\n<expiry>\n<nonce>`.
- **Cookie flags:** `__Host-`, Secure, HttpOnly, SameSite=Strict, `days` long (1-30).
- **Rate limit:** at most 5 failures a minute per source and 30 a minute from all sources together, counted before any check; then 429. The source is the front's `X-Forwarded-For`, which the front writes from the TCP peer after dropping the client's own: IPv4 per address, IPv6 per /64. At most 1024 sources are tracked; past that, new ones get 429 until entries expire.
  - **The cost of the global limit, accepted (lux, host 0348):** anyone who sends 30 bad tries a minute, from 6 addresses, keeps `/login` answering 429 for everyone, colin included, for as long as they keep at it. For one user that is the right trade: brute force is worse than a lockout, and ssh remains the way in.
- **/logout:** a GET is a page with a "Log out" button; the POST it sends, from this site only (`Sec-Fetch-Site: same-origin` or a matching `Origin`; otherwise 403, so no other site can log colin out), clears the cookie and the site's browser storage (`Clear-Site-Data: "storage"`: the pages' caches of the private field, experiment 0350).
- **At start:** makes the signing key if it doesn't exist (the key handler never replaces one) and writes its public half to `<dir>/session.pub`, the front's `session-key`, so a host reads it there rather than in the key directory.

**Args, all required:** `listen`, `host`, `key`, `totp`, `days`, `dir` (its state directory under the filesystem root, no leading `/`: `var/lib/host/login` under a host's root actor, whose children are rooted at `/`), `after-login` (where a login lands, e.g. `/personal`).

**`after-login` is a path on this host, never a URL,** so it can't become an open redirect: a leading `/`, then only `A-Z a-z 0-9 - . _ ~ /`, with no `//` and no `/.` (no `.` or `..` segment). So no scheme, backslash, query, `%`-escape or CR/LF. Anything else refuses the start.

**Revoking every session:** raise the front's `not-before`, or make a new key.

`examples/` has the three manifests as root would give them.

## Tests

`tests/test-front`: the package in a throwaway daemon (never :7777), with a test certificate and stub services. It covers:
- routing and bad paths;
- header stripping and setting, including spoofed forwarding claims;
- bodies (binary, split, chunked, too large);
- SSE streaming;
- every limit, at its real deadline;
- the redirect mode;
- Set-Cookie and Clear-Site-Data from a service only where its route names them (a public and a private route's are dropped; the login's pass);
- the CSP: on proxied, error, redirect, login and SSE responses, once; a service's own CSP headers dropped, a bare-LF head rebuilt, a bad header name and a close without a head 502;
- the login, end to end through the front (a wrong password; the right password and code, landing on `after-login`; a code used twice; a private route with and without the session; the service seeing colin and not the cookie; a forged, re-dated, other-host or pre-not-before cookie; cross-site and same-origin POSTs; logout; the rate limit);
- refused starts (a bad route; an `after-login` that is a URL, has a query or a `..`).

```sh
THEATER_REPL=<theater-repl with bundle, v0.1.58+> tests/test-front
```

CI runs it in the flake's dev shell (theater-repl v0.1.88, by sha256) with `CONNECT_DEADLINE=1`, so the stalled-connect check runs: once bundling the sources in the test, and once on the built packages (`FRONT_PACKAGES=<dir>`), as a host runs them. A released package has no messages, so it can't send a start report; with `FRONT_PACKAGES` the test waits for its port instead, and a refused start shows only as never listening.

## Release (experiment 0348)

`front.wasm` and `login.wasm` are built by nix from a tag, reproducibly: `nix build github:colinrozzi/front/vX.Y.Z` gives the same bytes as the release's assets, and CI builds twice and compares (`--rebuild`).

- `bin/build OUT`: bundles each with `theater-repl bundle --manifest package/<name>.toml`, so a package imports only the interfaces its manifest template grants (front: self, tcp, timer; login: self, tcp, timer, random, keys, filesystem). The bundler is the theater-repl release `WISP` names, pinned by sha256 in `flake.nix`.
- `package/front.toml`, `package/login.toml`: the templates, with `@NAMES@` a host fills in. A host's manifest keeps the same handler types (a missing one fails the spawn) and states every grant. `self` is required: the start file's outcome names the actor.
- A pushed tag `vX.Y.Z` (colinrozzi's) runs `.github/workflows/release.yml`: it builds with a read-only token, and a separate job publishes the two wasms, their `.sha256` files and the two templates. A release is never replaced.

## Next

- The host PR that runs it on server2 (after 0310). The port opening is colin's approval.
