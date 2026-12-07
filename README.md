# front

The front of a host (colinrozzi/host): one Theater actor that owns :443 and :80, terminates TLS, routes requests by host and path to the services root runs, and checks colin's login before private routes. It replaces Caddy's job on server3. A package started by root from a reviewed manifest; see host's PLAN.md. Design: the field document doc/front-v0 (experiment ticket 0309).

## v0: public routes

`front.wisp` is the whole package. Root starts it twice from the same wasm:

- **front** (`arg mode front`): listens with the tcp block's `server_tls`, so every connection is TLS before the front reads a byte. It routes by host and path to `127.0.0.1:<port>`.
- **redirect** (`arg mode redirect`): plain HTTP. It answers 308 to `https://<host><path>` for the routes' hosts and nothing else. (One actor can't serve TLS and plain HTTP: `server_tls` covers the whole tcp block.)

**Args, all required** (a start file can't test for a missing one):
- `mode`;
- `listen`;
- `routes` (a count, 1-24);
- `route-1` .. `route-<routes>`, each `HOST PREFIX PORT ACCESS [HEADER,HEADER...]`.

The longest matching prefix of the request's host wins, matching only at a `/`. `ACCESS` is `public`; a private route refuses the start until the login exists.

**What passes to a service:**
- the method, the path and query as sent, and the client's headers;
- `Cookie` and `Authorization` only if the route names them.

**What never passes:**
- hop-by-hop headers;
- `Host`, which the front sets from the route;
- `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `X-Front-*` from the client.

The front sets `X-Forwarded-Proto: https`, `X-Forwarded-For` (the peer) and `X-Forwarded-Host` itself.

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
| Connecting to a service | `connect_timeout_secs` = 1 in the manifest | 502 |

**The 1 s connect deadline matters:** the front's one handler waits on the connect, so a stuck service delays every client by that much. It needs theater #276 in the theater-repl the package runs on (v0.1.66+).

**Refused with 400:**
- a header name that isn't an RFC 9110 token, so `Cookie :`, a tab or a CR can't be trimmed into a real header upstream;
- folded header lines;
- paths with `..`, `//`, `\`, control bytes, or an encoded slash, dot, backslash or NUL (`%2f %2e %5c %00`), since routing matches the raw path and a service decodes it. Only the path part is checked, so an encoded query passes. An unknown host gets 421, and no route 404. Errors are fixed text, never an echo of the request.

`examples/` has the two manifests as root would give them.

## Tests

`tests/test-front`: the package in a throwaway daemon (never :7777), with a test certificate and stub services. It covers:
- routing and bad paths;
- header stripping and setting, including spoofed forwarding claims;
- bodies (binary, split, chunked, too large);
- SSE streaming;
- every limit, at its real deadline;
- the redirect mode;
- refused starts.

```sh
THEATER_REPL=<theater-repl with bundle, v0.1.58+> tests/test-front
```

CI runs it with theater-repl v0.1.66, checked by size and sha256, and with `CONNECT_DEADLINE=1`, so the stalled-connect check runs.

## Next

- The login (`login.wisp`, its own package, and private routes; doc/front-v0 section 5).
- Plain `theater spawn` once bundle `--manifest` lands.
- The host PR that runs it on server2 (after 0310). The port opening is colin's approval.
