# Changelog

## v0.1.2 (2026-12-14, experiment 0354, #9)

For services that ship on merge (host's deployer, experiment 0354), whose packages may run unreviewed
on colin's origin (lux 0cd973e5, 89e9d43a):

- One strict `Content-Security-Policy` on every response the front sends, proxied or its own (errors,
  redirects, SSE): `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';
  img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. A service's own
  `Content-Security-Policy` and `-Report-Only` are dropped, in any case.
- A service's response head is read in full (at most 32 KiB), checked as a request head is, and
  rebuilt with CRLF; a malformed head, or a service that closes before one, is a 502.
- `Set-Cookie` and `Clear-Site-Data` from a service pass only on a route that names them in its
  HEADERS list. **A host must add them to the login's routes when it moves to this release**
  (`HOST /login PORT public Set-Cookie,Clear-Site-Data`, and the same for `/logout`), or the login
  can't set its cookie.

## v0.1.1 (2026-12-12, experiment 0349, 0350)

- login.wisp takes `arg after-login` (required): where a successful login's 303 goes, e.g.
  `/personal`, since `/` may be a public page. It must be a path on this host (a leading `/`, then
  `A-Z a-z 0-9 - . _ ~ /`, no `//` or `/.`), so it can't become an open redirect; anything else
  refuses the start. A host must add it to login's manifest when it moves to this release.
- `/logout` also sends `Clear-Site-Data: "storage"`, so logging out clears what the site's pages
  keep in the browser (the tree's IndexedDB cache of the private field; experiment 0350, lux).
- `/logout` logs out only on a POST from this site (`Sec-Fetch-Site: same-origin`, or `Origin`
  matching the host), else 403, so another site can't log colin out (and wipe his cache) with a
  link or an image; a GET is a page with a "Log out" button (lux).

## v0.1.0 (experiment 0348)

The first release: `front.wasm` (both modes) and `login.wasm`, each bundled against its manifest
template in `package/` with theater-repl v0.1.88, built reproducibly by nix (`flake.nix`).

- login.wisp takes `arg dir`, its state directory, so a host's root actor can root it at `/` and
  limit it to `var/lib/host/login` (it read `login/` under its root before).
- `arg max-clients` (required, 1-4096): a cap on connections from all sources at once, 503 past it,
  on the front and the redirect, since each holds a second fd and theater's max_connections doesn't
  limit accepts (lux).
- No `idle_timeout_secs` in the template or examples: theater applies it to every tcp actor, so a
  child's must equal its spawner's, and a host's root sets none (the spawn is refused otherwise).
- The examples state every capability, the unused ones empty; the templates list only the handlers
  the packages import, and say so.
- login.wisp makes its signing key if it's missing and writes the public half to `<dir>/session.pub`.
- Redirect mode takes `arg acme PORT|-`: a GET of `/.well-known/acme-challenge/<token>` for a
  served host is proxied to the ACME client on `127.0.0.1:PORT`, so HTTP-01 renewals work while
  the front holds :80; nothing else is.
- The manifests carry a `self` handler, which a start file's outcome needs.
- tests/test-front runs against the built packages too (`FRONT_PACKAGES`).
