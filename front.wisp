; front.wisp — the front of a host (colinrozzi/host PLAN.md step 3, experiment 0309,
; doc/front-v0): routes each HTTP request by host and path to a local service port, from a
; reviewed list. A package started by root, in one of two modes (arg mode):
;   front     listens on arg listen with the tcp block's server_tls (auto_handshake), so every
;             connection is TLS before the front sees a byte; proxies to 127.0.0.1:<port>
;   redirect  listens on arg listen in plain HTTP and answers 308 to https://<host><path> for the
;             routes' hosts, nothing else (one actor can't serve TLS and plain: server_tls is the
;             whole tcp block's), except, with arg acme a port (else -), a GET of
;             /.well-known/acme-challenge/<token> for a routes' host, which it proxies to
;             127.0.0.1:<acme>, the ACME client's HTTP-01 listener, so certificates renew while the
;             front holds :80 (experiment 0348)
; Every arg is required (a start file can't test for a missing one): mode, listen, max-clients
; (connections at once from all sources, 1 to 4096; past it 503), routes (the count, 1 to 24), and route-1 .. route-<routes>, each "HOST PREFIX PORT ACCESS [HEADER,...]". The longest
; matching prefix of the request's host wins. ACCESS is public, or private: then the request
; needs a valid __Host-front cookie (made by login.wisp, verified here with arg session-key, the
; signing key's public half, and not before arg not-before, seconds; both required once any route
; is private), and a non-GET one must come from the same origin. Without a session, a GET gets
; 303 to /login, anything else 401. The service gets X-Front-User: colin and never the cookie. Cookie and Authorization reach a service only if its route names
; them; X-Forwarded-*, X-Real-IP, X-Front-* and Forwarded from the client never do, and the front
; sets X-Forwarded-Proto, -For and -Host itself. From a service, Set-Cookie and Clear-Site-Data reach
; the browser only if its route names them too (the login's routes), and its own CSP never does.
; HTTP/1.1, one request per connection both ways (Connection: close), the response relayed as it
; arrives (so SSE streams). Request bodies: Content-Length only, at most MAX-BODY. Every wait has a
; deadline, swept each second by on-tick; every buffer a cap.
; Every response carries the front's own Content-Security-Policy (CSP), and a service's own CSP
; headers never reach the browser (lux, experiment 0354: the pages behind it share colin's origin,
; and their packages ship on merge). So the front reads each service's response head, checks it as
; it checks a request's, and relays the rest as it arrives.
(event-buffer 64)
(tcp-set-write-timeout 10000)

(define MAX-HEAD 16384)
(define MAX-HEADERS 100)
(define MAX-BODY 1048576)
(define MAX-RESPONSE-HEAD 32768)  ; a service's status line and headers
(define MAX-PER-SOURCE 16)    ; connections from one address (IPv6: one /64) at once
; connections from all sources at once (arg max-clients, 1 to 4096): each holds a second fd to its
; service, and theater's max_connections doesn't limit accepts, so the front counts them itself (lux)
(define CLIENTS (vector 0 0))  ; 0 open now, 1 the cap
; deadlines, in ms on (now)'s u64 clock
(define HEAD-MS 10000u64)        ; request line and headers, from the connection
(define BODY-MS 30000u64)        ; the request body
(define FIRST-BYTE-MS 30000u64)  ; the service's first response byte
(define IDLE-MS 120000u64)       ; between response chunks (SSE sends a comment every 25 s)
; the one policy, for every page behind the front: each service's own was no wider than this
; (field-view's, tree-view's, login's at 2026-12-13); form-action 'self' is the login's, img-src
; 'self' the tree's
(define CSP "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
(define CSP-LINE (string-append "Content-Security-Policy: " CSP "\r\n"))

; ── text helpers ────────────────────────────────────────────────────────────
(define not (lambda (b) (if b 0 1)))
(define cat (lambda (xs) (if (null? xs) "" (string-append (car xs) (cat (cdr xs))))))
(define map-list (lambda (f xs acc) (if (null? xs) acc (map-list f (cdr xs) (list-push acc (f (car xs)))))))
(define num->str (lambda (n)
  (if (< n 10) (substring "0123456789" n (+ n 1))
    (string-append (num->str (/ n 10)) (num->str (- n (* 10 (/ n 10))))))))
(define digits-from (lambda (s i acc)
  (if (= i (string-len s)) acc
    (let (d (- (s32 (string-ref s i)) 48))
      (if (or (< d 0) (< 9 d)) -1 (digits-from s (+ i 1) (+ (* acc 10) d)))))))
; a decimal of 1 to 9 digits, or -1
(define str->num (lambda (s) (if (or (= (string-len s) 0) (< 9 (string-len s))) -1 (digits-from s 0 0))))
(define has-prefix (lambda (s p)
  (if (< (string-len s) (string-len p)) 0 (string=? (substring s 0 (string-len p)) p))))
(define split-from (lambda (s b i acc)
  (let (j (string-index s b i))
    (let (end (if (< j 0) (string-len s) j))
      (let (acc2 (if (< i end) (list-push acc (substring s i end)) acc))
        (if (< j 0) acc2 (split-from s b (+ j 1) acc2)))))))
(define b-space (string-ref " " 0))
(define b-comma (string-ref "," 0))
(define b-colon (string-ref ":" 0))
; ASCII case folded
(define fold (lambda (c) (if (and (< 64 c) (< c 91)) (+ c 32) c)))
(define ci-from (lambda (a b i)
  (if (= i (string-len a)) 1
    (if (= (fold (s32 (string-ref a i))) (fold (s32 (string-ref b i)))) (ci-from a b (+ i 1)) 0))))
(define ci=? (lambda (a b) (if (= (string-len a) (string-len b)) (ci-from a b 0) 0)))
(define ci-prefix (lambda (s p) (if (< (string-len s) (string-len p)) 0 (ci=? (substring s 0 (string-len p)) p))))
(define trim-from (lambda (s i) (if (and (< i (string-len s)) (= (s32 (string-ref s i)) 32)) (trim-from s (+ i 1)) i)))
(define trim-to (lambda (s j) (if (and (< 0 j) (= (s32 (string-ref s (- j 1))) 32)) (trim-to s (- j 1)) j)))
(define trim (lambda (s) (let (i (trim-from s 0)) (substring s i (trim-to s (string-len s))))))
; bytes 0-31 and 127 other than tab: never in a header value or path the front passes on
(define clean-from (lambda (s i)
  (if (= i (string-len s)) 1
    (let (c (s32 (string-ref s i)))
      (if (or (= c 127) (and (< c 32) (not (= c 9)))) 0 (clean-from s (+ i 1)))))))
(define clean? (lambda (s) (clean-from s 0)))

; ── config ──────────────────────────────────────────────────────────────────
(define MODE (start-arg "mode"))
; CFG: 0 the routes, each (vector host prefix port pass-headers); 1 the config errors
(define CFG (vector (list) (list)))
(define HOSTS (hash-map))
; redirect mode: the ACME client's loopback port, as text, or "" for none
(define ACME (vector ""))
(define ACME-PREFIX "/.well-known/acme-challenge/")
(define config-error (lambda (e) (begin (vector-set! CFG 1 (list-push (vector-ref CFG 1) e)) 0)))
(define add-route (lambda (k text)
  (let (w (split-from text b-space 0 (list)))
    (if (or (< (length w) 4) (< 5 (length w))) (config-error (string-append k ": want HOST PREFIX PORT ACCESS [HEADERS]"))
      (let (port (str->num (list-get w 2)))
        (if (or (< port 1) (< 65535 port)) (config-error (string-append k ": bad port"))
          (if (not (has-prefix (list-get w 1) "/")) (config-error (string-append k ": the prefix must start with /"))
            (if (not (or (string=? (list-get w 3) "public") (string=? (list-get w 3) "private")))
              (config-error (string-append k ": ACCESS is public or private"))
              (begin
                (vector-set! CFG 0 (list-push (vector-ref CFG 0) (vector (list-get w 0) (list-get w 1) (num->str port)
                  (if (= (length w) 5) (split-from (list-get w 4) b-comma 0 (list)) (list)) (list-get w 3))))
                (map-set! HOSTS (list-get w 0) 1)
                1)))))))))
(define any-private (lambda (rs) (if (null? rs) 0 (if (string=? (vector-ref (car rs) 4) "private") 1 (any-private (cdr rs))))))
(define read-routes (lambda (i n)
  (if (< n i) (length (vector-ref CFG 0))
    (let (k (string-append "route-" (num->str i)))
      (begin (add-route k (start-arg k)) (read-routes (+ i 1) n))))))

; the route for host and path, the longest matching prefix: (list route), or (list) for none
(define prefix-match (lambda (path p)
  (if (string=? p "/") 1
    (if (string=? path p) 1
      (if (has-prefix path p)
        (if (or (= (s32 (string-ref p (- (string-len p) 1))) 47) (= (s32 (string-ref path (string-len p))) 47)) 1 0)
        0)))))
(define best-from (lambda (rs host path best)
  (if (null? rs) best
    (let (r (car rs))
      (best-from (cdr rs) host path
        (if (and (string=? (vector-ref r 0) host) (prefix-match path (vector-ref r 1)))
          (if (or (null? best) (< (string-len (vector-ref (car best) 1)) (string-len (vector-ref r 1)))) (list r) best)
          best))))))
(define route-for (lambda (host path) (best-from (vector-ref CFG 0) host path (list))))

; ── responses ───────────────────────────────────────────────────────────────
(define respond (lambda (status body extra)
  (cat (list "HTTP/1.1 " status "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "
    (num->str (string-len body)) "\r\nCache-Control: no-store\r\n" CSP-LINE "Connection: close\r\n" extra "\r\n" body))))
; a fixed answer, never echoing the request, then close
(define fail (lambda (cid status body) (begin (tcp-send cid (respond status body "")) (drop cid) status)))

; ── connections ─────────────────────────────────────────────────────────────
; client -> (vector phase buf deadline upstream body-left source response-head route-headers);
; phase 0 the head, 1 the body, 2 waiting for the service's response head (gathered in
; response-head), 3 relaying the rest; route-headers the headers its route names
(define CL (hash-map))
; upstream -> its client
(define UP (hash-map))
(define known? (lambda (cid) (match (map-get CL cid) ((some v) 1) ((none) 0))))
; a known client's state (callers check known? first)
(define st (lambda (cid) (match (map-get CL cid) ((some v) v) ((none) (vector 0 "" 0u64 "" 0 "" "" (list))))))
; source -> its open connections
(define SRC (hash-map))
(define src-count (lambda (k) (match (map-get SRC k) ((some n) n) ((none) 0))))
(define src-release (lambda (k)
  (let (n (src-count k)) (if (< n 2) (map-delete! SRC k) (map-set! SRC k (- n 1))))))
; the address a connection comes from, IPv6 to its /64 (the first four groups as written)
(define v6-prefix (lambda (a) (let (g (split-from a b-colon 0 (list)))
  (if (< (length g) 4) a (cat (list (list-get g 0) ":" (list-get g 1) ":" (list-get g 2) ":" (list-get g 3) "::/64"))))))
; a peer "addr:port" or "[v6]:port" -> the address alone, for X-Forwarded-For
(define addr-of (lambda (peer)
  (if (has-prefix peer "[")
    (let (e (string-index peer (string-ref "]" 0) 0)) (substring peer 1 (if (< e 0) (string-len peer) e)))
    (host-of peer))))
(define source-of (lambda (peer)
  (if (has-prefix peer "[")
    (let (e (string-index peer (string-ref "]" 0) 0)) (v6-prefix (substring peer 1 (if (< e 0) (string-len peer) e))))
    (host-of peer))))
(define drop (lambda (cid)
  (begin
    (if (known? cid)
      (let (s (st cid))
        (begin
          (vector-set! CLIENTS 0 (- (vector-ref CLIENTS 0) 1))
          (src-release (vector-ref s 5))
          (let (u (vector-ref s 3))
            (if (string=? u "") 0 (begin (map-delete! UP u) (tcp-close u))))))
      0)
    (map-delete! CL cid)
    (tcp-close cid)
    "closed")))

; RFC 9110 tchar: a header name is 1+ of these and nothing else (no space, tab, CR or ":"), so
; "Cookie " or "Host\r" can never slip past never-pass and be trimmed into a real one upstream
(define TSYMBOLS "!#$%&'*+-.^_`|~")
(define code-in (lambda (s c i) (if (= i (string-len s)) 0 (if (= (s32 (string-ref s i)) c) 1 (code-in s c (+ i 1))))))
(define tchar? (lambda (c)
  (or (and (< 47 c) (< c 58)) (or (and (< 64 c) (< c 91)) (or (and (< 96 c) (< c 123)) (code-in TSYMBOLS c 0))))))
(define token-from (lambda (s i) (if (= i (string-len s)) 1 (if (tchar? (s32 (string-ref s i))) (token-from s (+ i 1)) 0))))
(define token? (lambda (s) (if (= (string-len s) 0) 0 (token-from s 0))))
; what is wrong with header lines i.., or ""
(define header-problem (lambda (lines i)
  (if (= i (length lines)) ""
    (let (l (list-get lines i))
      (if (and (< 0 (string-len l)) (or (= (s32 (string-ref l 0)) 32) (= (s32 (string-ref l 0)) 9))) "a folded header line"
        (let (c (string-index l b-colon 0))
          (if (< c 1) "a header line with no name"
            (if (not (token? (substring l 0 c))) "a header name that isn't a token"
              (if (not (clean? (substring l (+ c 1) (string-len l)))) "a control byte in a header"
                (header-problem lines (+ i 1)))))))))))
; checked header lines -> (list (name value) ...)
(define parse-headers (lambda (lines i acc)
  (if (= i (length lines)) acc
    (let (l (list-get lines i))
      (let (c (string-index l b-colon 0))
        (parse-headers lines (+ i 1) (list-push acc (list (substring l 0 c) (trim (substring l (+ c 1) (string-len l)))))))))))
(define header-get (lambda (hs name)
  (if (null? hs) "" (if (ci=? (car (car hs)) name) (car (cdr (car hs))) (header-get (cdr hs) name)))))
(define header-count (lambda (hs name n)
  (if (null? hs) n (header-count (cdr hs) name (if (ci=? (car (car hs)) name) (+ n 1) n)))))

; what a service never gets from the client: hop-by-hop, forwarding claims, the front's own
(define never-pass (lambda (name)
  (or (ci=? name "connection") (or (ci=? name "keep-alive") (or (ci=? name "proxy-connection")
  (or (ci=? name "te") (or (ci=? name "trailer") (or (ci=? name "upgrade") (or (ci=? name "host")
  (or (ci=? name "content-length") (or (ci=? name "forwarded") (or (ci=? name "x-real-ip")
  (or (ci-prefix name "x-forwarded-") (or (ci-prefix name "x-front-") (ci-prefix name "proxy-")))))))))))))))
(define named (lambda (xs name) (if (null? xs) 0 (if (ci=? (car xs) name) 1 (named (cdr xs) name)))))
(define pass? (lambda (route name)
  (if (never-pass name) 0
    (if (or (ci=? name "cookie") (ci=? name "authorization")) (named (vector-ref route 3) name) 1))))
(define kept (lambda (route hs acc)
  (if (null? hs) acc
    (kept route (cdr hs)
      (if (not (pass? route (car (car hs)))) acc
        (if (ci=? (car (car hs)) "cookie")
          (let (rest (join-semi (strip-session (split-from (car (cdr (car hs))) (string-ref ";" 0) 0 (list)) (list))))
            (if (string=? rest "") acc (list-push acc (cat (list "Cookie: " rest "\r\n")))))
          (list-push acc (cat (list (car (car hs)) ": " (car (cdr (car hs))) "\r\n")))))))))

; ── sessions (private routes) ───────────────────────────────────────────────
; u64 seconds since 1970, as login.wisp writes them
(define u64-digit (lambda (d) (if (= d 0) 0u64 (+ 1u64 (u64-digit (- d 1))))))
(define u64-from (lambda (s i acc)
  (if (= i (string-len s)) acc (u64-from s (+ i 1) (+ (* acc 10u64) (u64-digit (- (s32 (string-ref s i)) 48)))))))
(define digits-check (lambda (s i)
  (if (= i (string-len s)) 1
    (let (d (- (s32 (string-ref s i)) 48)) (if (or (< d 0) (< 9 d)) 0 (digits-check s (+ i 1)))))))
(define digits? (lambda (s n) (and (< 0 (string-len s)) (and (< (string-len s) (+ n 1)) (digits-check s 0)))))
(define hex-check (lambda (s i)
  (if (= i (string-len s)) 1
    (let (c (s32 (string-ref s i))) (if (or (and (< 47 c) (< c 58)) (and (< 96 c) (< c 103))) (hex-check s (+ i 1)) 0)))))
(define hex? (lambda (s n) (and (= (string-len s) n) (hex-check s 0))))
; SESS: 0 the session key's public half, 1 not-before (u64), 2 whether any route is private
(define SESS (vector "" 0u64 0))
; the __Host-front value among a Cookie header's pairs, or ""
(define front-cookie (lambda (pairs)
  (if (null? pairs) ""
    (let (p (trim (car pairs)))
      (if (has-prefix p "__Host-front=") (substring p 13 (string-len p)) (front-cookie (cdr pairs)))))))
; whether a cookie value is a live session for host: v1.<issued>.<expiry>.<nonce>.<sig>, signed by
; the session key over "front-session v1\n<host>\n<issued>\n<expiry>\n<nonce>", issued no earlier
; than not-before, expiry still ahead
(define session-ok (lambda (v host)
  (let (w (split-from v (string-ref "." 0) 0 (list)))
    (if (not (= (length w) 5)) 0
      (if (not (and (string=? (list-get w 0) "v1") (and (digits? (list-get w 1) 12) (and (digits? (list-get w 2) 12)
            (and (hex? (list-get w 3) 32) (hex? (list-get w 4) 128))))))
        0
        (let (issued (u64-from (list-get w 1) 0 0u64))
          (let (expiry (u64-from (list-get w 2) 0 0u64))
            (if (or (< issued (vector-ref SESS 1)) (not (< (/ (now) 1000u64) expiry))) 0
              (verify (vector-ref SESS 0) (list-get w 4)
                (cat (list "front-session v1\n" host "\n" (list-get w 1) "\n" (list-get w 2) "\n" (list-get w 3))))))))))))
; "" to let a request through, else what to answer: login (303 to /login), unauthorized, cross-site
(define gate (lambda (route hs host method)
  (if (not (string=? (vector-ref route 4) "private")) ""
    (let (cookie (front-cookie (split-from (header-get hs "cookie") (string-ref ";" 0) 0 (list))))
      (if (not (session-ok cookie host)) (if (or (string=? method "GET") (string=? method "HEAD")) "login" "unauthorized")
        (if (or (string=? method "GET") (string=? method "HEAD")) ""
          (if (or (string=? (header-get hs "sec-fetch-site") "same-origin") (string=? (header-get hs "origin") (string-append "https://" host))) ""
            "cross-site")))))))
(define refuse (lambda (cid why)
  (if (string=? why "login")
    (begin (tcp-send cid (respond "303 See Other" "" "Location: /login\r\n")) (drop cid) "to login")
    (if (string=? why "unauthorized") (fail cid "401 Unauthorized" "log in first\n")
      (fail cid "403 Forbidden" "not from this site\n")))))
; a Cookie value without the session's own pair, so no service ever sees the session
(define strip-session (lambda (pairs acc)
  (if (null? pairs) acc
    (strip-session (cdr pairs)
      (if (has-prefix (trim (car pairs)) "__Host-front=") acc (list-push acc (trim (car pairs))))))))
(define join-semi (lambda (xs) (if (null? xs) "" (if (null? (cdr xs)) (car xs) (string-append (car xs) (string-append "; " (join-semi (cdr xs))))))))

; the host without a port, lower case kept as sent (routes name hosts as browsers send them)
(define host-of (lambda (h) (let (c (string-index h b-colon 0)) (if (< c 0) h (substring h 0 c)))))
; a path the front will route: /, no NUL or control byte, no "..", "//", "%2f" or backslash
; the path part of a target (before any ?)
(define path-of (lambda (t) (let (q (string-index t (string-ref "?" 0) 0)) (if (< q 0) t (substring t 0 q)))))
; none of these in the path: routing matches the raw path but a service decodes it, so an encoded
; dot, slash, backslash or NUL could route as one path and arrive as another (lux)
(define no-sub (lambda (p subs) (if (null? subs) 1 (if (< -1 (string-index p (car subs))) 0 (no-sub p (cdr subs))))))
(define BAD-PARTS (list ".." "//" "\\" "%2f" "%2F" "%2e" "%2E" "%5c" "%5C" "%00"))
(define good-path (lambda (target)
  (and (has-prefix target "/") (and (clean? target) (no-sub (path-of target) BAD-PARTS)))))

; an HTTP-01 challenge's path: the prefix, then a token of base64url characters, no query
(define b64url-from (lambda (s i)
  (if (= i (string-len s)) 1
    (let (c (s32 (string-ref s i)))
      (if (or (and (< 47 c) (< c 58)) (or (and (< 64 c) (< c 91)) (or (and (< 96 c) (< c 123)) (or (= c 45) (= c 95)))))
        (b64url-from s (+ i 1)) 0)))))
(define acme-path? (lambda (target)
  (and (has-prefix target ACME-PREFIX)
    (and (< (string-len ACME-PREFIX) (string-len target)) (b64url-from target (string-len ACME-PREFIX))))))

; a whole head in s (up to but not including the blank line): answer or start forwarding
(define handle-head (lambda (cid s head rest)
  (let (lines (split-from head (string-ref "\n" 0) 0 (list)))
    (let (lines (map-list (lambda (l) (if (and (< 0 (string-len l)) (= (s32 (string-ref l (- (string-len l) 1))) 13)) (substring l 0 (- (string-len l) 1)) l)) lines (list)))
      (let (rl (split-from (car lines) b-space 0 (list)))
        (if (or (not (= (length rl) 3)) (not (or (string=? (list-get rl 2) "HTTP/1.1") (string=? (list-get rl 2) "HTTP/1.0"))))
          (fail cid "400 Bad Request" "bad request line\n")
          (if (< MAX-HEADERS (- (length lines) 1)) (fail cid "431 Request Header Fields Too Large" "too many headers\n")
            (let (problem (header-problem lines 1))
              (if (not (string=? problem "")) (fail cid "400 Bad Request" (string-append problem "\n"))
                (let (hs (parse-headers lines 1 (list)))
                (if (not (= (header-count hs "host" 0) 1)) (fail cid "400 Bad Request" "one Host header, please\n")
                  (let (host (host-of (header-get hs "host")))
                  (let (target (list-get rl 1))
                    (if (string=? MODE "redirect")
                      (if (= (match (map-get HOSTS host) ((some x) 1) ((none) 0)) 0)
                        (fail cid "421 Misdirected Request" "not a host served here\n")
                        (if (not (good-path target)) (fail cid "400 Bad Request" "bad path\n")
                          (if (and (not (string=? (vector-ref ACME 0) "")) (and (string=? (list-get rl 0) "GET") (acme-path? target)))
                            (forward-route cid s hs host target "GET" rest (vector host ACME-PREFIX (vector-ref ACME 0) (list) "public"))
                          (begin
                            (tcp-send cid (respond "308 Permanent Redirect" ""
                              (cat (list "Location: https://" host target "\r\n"))))
                            (drop cid) "redirected"))))
                      (forward cid s hs host target (list-get rl 0) rest)))))))))))))))

(define forward (lambda (cid s hs host target method rest)
  (if (= (match (map-get HOSTS host) ((some x) 1) ((none) 0)) 0) (fail cid "421 Misdirected Request" "not a host served here\n")
    (if (not (good-path target)) (fail cid "400 Bad Request" "bad path\n")
      (let (found (route-for host (let (q (string-index target (string-ref "?" 0) 0)) (if (< q 0) target (substring target 0 q)))))
        (if (null? found) (fail cid "404 Not Found" "not found\n")
          (forward-route cid s hs host target method rest (car found))))))))

; a routed request: the login check, then the body's checks, then connect to the service and send
; the head
(define forward-route (lambda (cid s hs host target method rest route)
          (let (why (gate route hs host method))
          (if (not (string=? why "")) (refuse cid why)
          (if (not (string=? (header-get hs "transfer-encoding") "")) (fail cid "411 Length Required" "chunked request bodies are not taken; send Content-Length\n")
            (let (cl (if (string=? (header-get hs "content-length") "") 0 (str->num (header-get hs "content-length"))))
              (if (or (< cl 0) (< 1 (header-count hs "content-length" 0))) (fail cid "400 Bad Request" "bad Content-Length\n")
                (if (< MAX-BODY cl) (fail cid "413 Content Too Large" "the body is too large\n")
                  (match (tcp-connect (string-append "127.0.0.1:" (vector-ref route 2)))
                    ((err e) (fail cid "502 Bad Gateway" "the service is not answering\n"))
                    ((ok u)
                      (let (peer (match (tcp-peer cid) ((ok p) (addr-of p)) ((err e) "")))
                        (begin
                          (map-set! UP u cid)
                          (tcp-set-active u "active")
                          (tcp-send u (cat (list method " " target " HTTP/1.1\r\nHost: " host "\r\n"
                            (cat (kept route hs (list)))
                            (if (< 0 cl) (cat (list "Content-Length: " (num->str cl) "\r\n")) "")
                            "X-Forwarded-Proto: https\r\nX-Forwarded-For: " peer "\r\nX-Forwarded-Host: " host
                            (if (string=? (vector-ref route 4) "private") "\r\nX-Front-User: colin" "")
                            "\r\nConnection: close\r\n\r\n")))
                          (let (now-body (if (< cl (string-len rest)) (substring rest 0 cl) rest))
                            (begin
                              (if (< 0 (string-len now-body)) (tcp-send u now-body) 0)
                              (let (left (- cl (string-len now-body)))
                                (begin
                                  (vector-set! s 0 (if (< 0 left) 1 2))
                                  (vector-set! s 1 "")
                                  (vector-set! s 2 (+ (now) (if (< 0 left) BODY-MS FIRST-BYTE-MS)))
                                  (vector-set! s 3 u)
                                  (vector-set! s 7 (vector-ref route 3))
                                  (vector-set! s 4 left)))
                              "forwarded"))))))))))))))

(define client-data (lambda (cid s data)
  (let (phase (vector-ref s 0))
    (if (= phase 0)
      (let (buf (string-append (vector-ref s 1) (bytes->string data)))
        (let (j (string-index buf "\r\n\r\n"))
          (if (< j 0)
            (if (< MAX-HEAD (string-len buf)) (fail cid "431 Request Header Fields Too Large" "the head is too large\n")
              (begin (vector-set! s 1 buf) "head"))
            (if (< MAX-HEAD j) (fail cid "431 Request Header Fields Too Large" "the head is too large\n")
              (handle-head cid s (substring buf 0 j) (substring buf (+ j 4) (string-len buf)))))))
      (if (= phase 1)
        (let (left (vector-ref s 4))
        (let (d (bytes->string data))
          (let (part (if (< left (string-len d)) (substring d 0 left) d))
            (begin
              (tcp-send (vector-ref s 3) part)
              (vector-set! s 4 (- left (string-len part)))
              (if (= (vector-ref s 4) 0)
                (begin (vector-set! s 0 2) (vector-set! s 2 (+ (now) FIRST-BYTE-MS)) "body sent")
                "body")))))
        "ignored: one request per connection")))))

; a source past MAX-PER-SOURCE, or any past max-clients in all, gets 503 and is closed, so neither one
; client nor many can hold every connection
(define on-connection (lambda (cid)
  (let (k (source-of (match (tcp-peer cid) ((ok p) p) ((err e) ""))))
    (begin
      (tcp-activate cid)
      (if (and (< (src-count k) MAX-PER-SOURCE) (< (vector-ref CLIENTS 0) (vector-ref CLIENTS 1)))
        (begin
          (map-set! SRC k (+ (src-count k) 1))
          (vector-set! CLIENTS 0 (+ (vector-ref CLIENTS 0) 1))
          (tcp-set-active cid "active")
          (map-set! CL cid (vector 0 "" (+ (now) HEAD-MS) "" 0 k "" (list)))
          "connected")
        (begin
          (tcp-send cid (respond "503 Service Unavailable"
            (if (< (src-count k) MAX-PER-SOURCE) "too many connections\n" "too many connections from one address\n") ""))
          (tcp-close cid)
          (if (< (src-count k) MAX-PER-SOURCE) "refused: too many in all" "refused: too many from one source")))))))

; ── the service's response ──────────────────────────────────────────────────
(define strip-cr (lambda (l) (if (and (< 0 (string-len l)) (= (s32 (string-ref l (- (string-len l) 1))) 13)) (substring l 0 (- (string-len l) 1)) l)))
; what never reaches the browser from a service: its own CSP; and Set-Cookie and Clear-Site-Data
; unless its route names them (the login's), so a service that ships unreviewed can't plant or
; delete cookies, or clear the site's storage, on colin's origin (lux 89e9d43a)
(define dropped-response? (lambda (l named-headers)
  (let (name (substring l 0 (string-index l b-colon 0)))
    (or (ci=? name "content-security-policy") (or (ci=? name "content-security-policy-report-only")
      (and (or (ci=? name "set-cookie") (ci=? name "clear-site-data")) (not (named named-headers name))))))))
(define keep-response (lambda (ls named-headers acc)
  (if (null? ls) acc
    (keep-response (cdr ls) named-headers
      (if (dropped-response? (car ls) named-headers) acc (list-push acc (string-append (car ls) "\r\n")))))))
; a service's head (no blank line) as the front sends it on: its lines split on LF, each checked as a
; request's are (a token name, no folding, no control byte), its CSP headers dropped and the front's
; added; "" if it isn't a head the front will pass. Rebuilt, so a browser parses only these lines
(define rewrite-head (lambda (head named-headers)
  (let (lines (map-list strip-cr (split-from head (string-ref "\n" 0) 0 (list)) (list)))
    (if (or (null? lines) (or (not (has-prefix (car lines) "HTTP/1.")) (not (clean? (car lines))))) ""
      (if (not (string=? (header-problem lines 1) "")) ""
        (cat (list (car lines) "\r\n" (cat (keep-response (cdr lines) named-headers (list))) CSP-LINE "\r\n")))))))
(define relay (lambda (client s data)
  (match (tcp-send client data)
    ((err x) (drop client))
    ((ok x) (begin (vector-set! s 0 3) (vector-set! s 2 (+ (now) IDLE-MS)) "relayed")))))
; the service's bytes before its head is whole: gathered (within MAX-RESPONSE-HEAD and the
; first-byte deadline), then the rebuilt head and whatever came after it
(define response-head (lambda (client s buf)
  (let (j (string-index buf "\r\n\r\n"))
    (if (< j 0)
      (if (< MAX-RESPONSE-HEAD (string-len buf)) (fail client "502 Bad Gateway" "the service's response head is too large\n")
        (begin (vector-set! s 6 buf) "response head"))
      (if (< MAX-RESPONSE-HEAD j) (fail client "502 Bad Gateway" "the service's response head is too large\n")
        (let (head (rewrite-head (substring buf 0 j) (vector-ref s 7)))
          (if (string=? head "") (fail client "502 Bad Gateway" "the service's response head is malformed\n")
            (begin (vector-set! s 6 "") (relay client s (string-append head (substring buf (+ j 4) (string-len buf))))))))))))

(define on-data (lambda (e)
  (let (cid (car e))
  (let (data (car (cdr e)))
    (match (map-get UP cid)
      ((some client)
        (if (not (known? client)) "dropped"
          (let (s (st client))
            (if (= (vector-ref s 0) 3) (relay client s data)
              (response-head client s (string-append (vector-ref s 6) (bytes->string data)))))))
      ((none)
        (if (known? cid) (client-data cid (st cid) data) "dropped")))))))

(define on-close (lambda (e)
  (let (cid (car e))
    (match (map-get UP cid)
      ; the service closed: the response is whole, or never began (502)
      ((some client)
        (begin
          (map-delete! UP cid)
          (if (known? client)
            (let (s (st client))
              (begin
                (vector-set! s 3 "")
                (if (< (vector-ref s 0) 3) (fail client "502 Bad Gateway" "the service closed without a response\n") (drop client))))
            (drop client))))
      ((none) (drop cid))))))

; past a deadline: 408 while the request is still arriving, 504 while waiting for the service's
; first byte, else just close (a response had begun)
(define expire-one (lambda (cid t)
  (if (not (known? cid)) 0
    (let (s (st cid))
      (if (not (< (vector-ref s 2) t)) 0
        (if (< (vector-ref s 0) 2) (fail cid "408 Request Timeout" "the request took too long\n")
          (if (= (vector-ref s 0) 2) (fail cid "504 Gateway Timeout" "the service took too long\n")
            (drop cid))))))))
(define expire (lambda (cids t)
  (if (null? cids) "swept" (begin (expire-one (car cids) t) (expire (cdr cids) t)))))
(define on-tick (lambda (name) (expire (map-keys CL) (now))))

; start: the routes, then listen; any config error stops the start, naming every one
(let (n (str->num (start-arg "routes")))
  (if (or (< n 1) (< 24 n)) (error "routes is the number of routes, 1 to 24")
    (begin
      (read-routes 1 n)
      (let (m (str->num (start-arg "max-clients")))
        (if (or (< m 1) (< 4096 m)) (config-error "max-clients: connections at once from all sources, 1 to 4096")
          (vector-set! CLIENTS 1 m)))
      ; redirect mode's ACME port (required there): a port, or - for none
      (if (string=? MODE "redirect")
        (let (a (start-arg "acme"))
          (if (string=? a "-") 0
            (let (port (str->num a))
              (if (or (< port 1) (< 65535 port)) (config-error "acme: the ACME client's port, or -")
                (vector-set! ACME 0 (num->str port))))))
        0)
      (if (any-private (vector-ref CFG 0))
        (begin
          (vector-set! SESS 0 (start-arg "session-key"))
          (vector-set! SESS 1 (u64-from (start-arg "not-before") 0 0u64))
          (if (not (hex? (vector-ref SESS 0) 64)) (config-error "session-key: 64 hex digits, the signing key's public half") 0)
          (if (not (digits? (start-arg "not-before") 12)) (config-error "not-before: seconds since 1970 (0 for none)") 0))
        0)
      (if (not (null? (vector-ref CFG 1))) (error (cat (map-list (lambda (e) (string-append e "; ")) (vector-ref CFG 1) (list))))
        (if (not (or (string=? MODE "front") (string=? MODE "redirect"))) (error "mode is front or redirect")
          (let (addr (start-arg "listen"))
            (begin (set-interval "sweep" 1000) (tcp-listen addr))))))))
