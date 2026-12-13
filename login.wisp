; login.wisp — colin's login, its own package beside front.wisp (experiment 0309, doc/front-v0
; section 5, lux). It holds what the public front must not: the signing key for session cookies
; (key handler), the TOTP check (key handler, so the secret never enters this actor) and the scrypt
; password hash. It listens on loopback only; the front routes /login and /logout to it.
;   GET /login        the form
;   POST /login       password (scrypt-check against login/hash) and code (totp-check, a step later
;                     than login/totp-last, which is then stored durably): 303 to after-login with
;                     __Host-front=v1.<issued>.<expiry>.<nonce>.<sig>, sig = sign(key) over
;                     "front-session v1\n<host>\n<issued>\n<expiry>\n<nonce>"; the front verifies
;                     it with the key's public half
;   GET /logout       a page with a "Log out" button, which posts to /logout; it changes nothing
;   POST /logout      from this site only (Sec-Fetch-Site same-origin, or Origin https://<Host>):
;                     clears the cookie and the site's storage (Clear-Site-Data), 303 to /login;
;                     from anywhere else 403, so another site can't log colin out (lux)
; At most 5 failed logins a minute per source and 30 from all sources together, counted before
; any check, then 429 (lux). The source is the front's X-Forwarded-For (it sets and overwrites it;
; nothing else reaches this port), as root keys sources: IPv4 per address, IPv4-mapped as IPv4,
; IPv6 per /64. At most 1024 sources are tracked; past that, new ones get 429 until entries expire.
; Args, all required: listen, host (the cookie's host), key (the signing key's name), totp (the
; TOTP secret's name), days (the cookie's life, 1 to 30), dir (its state: <dir>/hash, <dir>/totp-last),
; after-login (where a login lands: a path on this host, e.g. /personal; experiment 0349).
(event-buffer 64)
(tcp-set-write-timeout 10000)

(define MAX-HEAD 8192)
(define MAX-BODY 4096)
(define FAIL-LIMIT 5)        ; failures a minute from one source
(define GLOBAL-LIMIT 30)     ; failures a minute from all sources together
(define MAX-SOURCES 1024)    ; sources tracked at once
(define HEAD-MS 10000u64)

; ── text helpers ────────────────────────────────────────────────────────────
(define not (lambda (b) (if b 0 1)))
(define cat (lambda (xs) (if (null? xs) "" (string-append (car xs) (cat (cdr xs))))))
(define num->str (lambda (n)
  (if (< n 10) (substring "0123456789" n (+ n 1))
    (string-append (num->str (/ n 10)) (num->str (- n (* 10 (/ n 10))))))))
(define digits-from (lambda (s i acc)
  (if (= i (string-len s)) acc
    (let (d (- (s32 (string-ref s i)) 48))
      (if (or (< d 0) (< 9 d)) -1 (digits-from s (+ i 1) (+ (* acc 10) d)))))))
(define str->num (lambda (s) (if (or (= (string-len s) 0) (< 9 (string-len s))) -1 (digits-from s 0 0))))
(define has-prefix (lambda (s p)
  (if (< (string-len s) (string-len p)) 0 (string=? (substring s 0 (string-len p)) p))))
(define split-from (lambda (s b i acc)
  (let (j (string-index s b i))
    (let (end (if (< j 0) (string-len s) j))
      (let (acc2 (if (< i end) (list-push acc (substring s i end)) acc))
        (if (< j 0) acc2 (split-from s b (+ j 1) acc2)))))))
(define fold (lambda (c) (if (and (< 64 c) (< c 91)) (+ c 32) c)))
(define ci-from (lambda (a b i)
  (if (= i (string-len a)) 1
    (if (= (fold (s32 (string-ref a i))) (fold (s32 (string-ref b i)))) (ci-from a b (+ i 1)) 0))))
(define ci=? (lambda (a b) (if (= (string-len a) (string-len b)) (ci-from a b 0) 0)))
(define trim-from (lambda (s i) (if (and (< i (string-len s)) (= (s32 (string-ref s i)) 32)) (trim-from s (+ i 1)) i)))
(define trim-to (lambda (s j) (if (and (< 0 j) (= (s32 (string-ref s (- j 1))) 32)) (trim-to s (- j 1)) j)))
(define trim (lambda (s) (let (i (trim-from s 0)) (substring s i (trim-to s (string-len s))))))

; ── u64 (seconds since 1970) ────────────────────────────────────────────────
(define u64-digit (lambda (d) (if (= d 0) 0u64 (+ 1u64 (u64-digit (- d 1))))))
(define u64-from (lambda (s i acc)
  (if (= i (string-len s)) acc
    (u64-from s (+ i 1) (+ (* acc 10u64) (u64-digit (- (s32 (string-ref s i)) 48)))))))
; 1 to 12 decimal digits -> u64, or 0u64 for anything else
(define digits-check (lambda (s i)
  (if (= i (string-len s)) 1
    (let (d (- (s32 (string-ref s i)) 48)) (if (or (< d 0) (< 9 d)) 0 (digits-check s (+ i 1)))))))
(define str->u64 (lambda (s)
  (if (or (= (string-len s) 0) (or (< 12 (string-len s)) (not (digits-check s 0)))) 0u64 (u64-from s 0 0u64))))
(define digit-of (lambda (r i) (if (= r (u64-digit i)) (substring "0123456789" i (+ i 1)) (digit-of r (+ i 1)))))
(define u64->str (lambda (n)
  (if (< n 10u64) (digit-of n 0)
    (let (q (/ n 10u64)) (string-append (u64->str q) (digit-of (- n (* q 10u64)) 0))))))
(define now-secs (lambda () (/ (now) 1000u64)))

; ── config ──────────────────────────────────────────────────────────────────
(define HOST (start-arg "host"))
(define KEY (start-arg "key"))
(define TOTP (start-arg "totp"))
(define DAYS (str->num (start-arg "days")))
; its state directory under the filesystem root, no leading / ("login" in the tests,
; "var/lib/host/login" under a host's root actor, whose children are rooted at "/")
(define DIR (start-arg "dir"))
; where a login lands. Only a plain path on this host, so it can never become an open redirect: a
; leading /, then A-Z a-z 0-9 - . _ ~ and /, no // (a scheme-relative URL) and no /. (no . or ..
; segment); nothing else, so no scheme, backslash, query, %-escape, space or CR/LF.
(define path-char? (lambda (c)
  (or (and (< 96 c) (< c 123)) (or (and (< 64 c) (< c 91)) (or (and (< 47 c) (< c 58))
    (or (= c 45) (or (= c 46) (or (= c 95) (or (= c 126) (= c 47))))))))))
(define path-chars? (lambda (s i) (if (= i (string-len s)) 1 (if (path-char? (s32 (string-ref s i))) (path-chars? s (+ i 1)) 0))))
(define local-path? (lambda (s)
  (and (has-prefix s "/")
    (and (path-chars? s 0) (and (< (string-index s "//" 0) 0) (< (string-index s "/." 0) 0))))))
(define AFTER-LOGIN (start-arg "after-login"))

; ── form decoding ───────────────────────────────────────────────────────────
(define hexval (lambda (c)
  (if (and (< 47 c) (< c 58)) (- c 48) (if (and (< 96 (fold c)) (< (fold c) 103)) (- (fold c) 87) -1))))
; application/x-www-form-urlencoded value -> its bytes as a string ("+" a space, %XX a byte); a
; malformed % keeps its bytes as they are
(define url-decode-from (lambda (s i acc)
  (if (= i (string-len s)) (bytes->string acc)
    (let (c (s32 (string-ref s i)))
      (if (= c 43) (url-decode-from s (+ i 1) (list-push acc 32))
        (if (and (= c 37) (< (+ i 2) (string-len s)))
          (let (h (hexval (s32 (string-ref s (+ i 1)))))
            (let (l (hexval (s32 (string-ref s (+ i 2)))))
              (if (or (< h 0) (< l 0)) (url-decode-from s (+ i 1) (list-push acc c))
                (url-decode-from s (+ i 3) (list-push acc (+ (* h 16) l))))))
          (url-decode-from s (+ i 1) (list-push acc c))))))))
; the value of field `name` in a form body, or ""
(define form-field (lambda (pairs name)
  (if (null? pairs) ""
    (let (p (car pairs))
      (let (e (string-index p (string-ref "=" 0) 0))
        (if (and (< 0 e) (string=? (substring p 0 e) name)) (url-decode-from (substring p (+ e 1) (string-len p)) 0 (list))
          (form-field (cdr pairs) name)))))))

; ── responses ───────────────────────────────────────────────────────────────
(define SECURITY "Cache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n")
(define respond (lambda (status ctype body extra)
  (cat (list "HTTP/1.1 " status "\r\nContent-Type: " ctype "\r\nContent-Length: " (num->str (string-len body))
    "\r\n" SECURITY "Connection: close\r\n" extra "\r\n" body))))
(define form-page (lambda (note)
  (cat (list "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Log in</title>"
    "<form method=post action=/login><p>" note "</p>"
    "<p><label>Password <input name=password type=password autocomplete=current-password required></label></p>"
    "<p><label>Code <input name=code inputmode=numeric autocomplete=one-time-code pattern=\"[0-9]{6}\" required></label></p>"
    "<p><button>Log in</button></p></form>"))))
(define html "text/html; charset=utf-8")
(define logout-page (cat (list "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Log out</title>"
  "<form method=post action=/logout><p><button>Log out</button></p></form>")))
(define redirect (lambda (to extra) (respond "303 See Other" "text/plain; charset=utf-8" "" (cat (list "Location: " to "\r\n" extra)))))
(define CLEAR "Set-Cookie: __Host-front=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict\r\n")
; logging out also clears what the site's pages keep in the browser (IndexedDB, localStorage: the
; tree's cache of the private field, experiment 0350; lux), so a shared device keeps nothing of it
(define CLEAR-STORAGE "Clear-Site-Data: \"storage\"\r\n")

; ── failures ────────────────────────────────────────────────────────────────
; an address -> the source it counts as: IPv4 as itself, ::ffff:a.b.c.d as a.b.c.d, other IPv6 by
; its first four groups (a /64; "::" written early only makes the key coarser, never finer)
(define v6-groups (lambda (a) (split-from a (string-ref ":" 0) 0 (list))))
(define source-key (lambda (a)
  (let (a (trim a))
    (if (< (string-index a (string-ref ":" 0) 0) 0) a
      (if (has-prefix a "::ffff:") (substring a 7 (string-len a))
        (let (g (v6-groups a))
          (if (< (length g) 4) (string-append a "/64")
            (cat (list (list-get g 0) ":" (list-get g 1) ":" (list-get g 2) ":" (list-get g 3) "::/64")))))))))
; source -> (vector failures window-start-secs); GLOBAL: the same for all sources together
(define FAILS (hash-map))
(define GLOBAL (vector 0 0u64))
(define live? (lambda (v t) (not (< (+ (vector-ref v 1) 60u64) t))))
(define prune (lambda (ks t)
  (if (null? ks) 0
    (begin
      (match (map-get FAILS (car ks)) ((some v) (if (live? v t) 0 (map-delete! FAILS (car ks)))) ((none) 0))
      (prune (cdr ks) t)))))
(define fails-of (lambda (src t) (match (map-get FAILS src) ((none) 0) ((some v) (if (live? v t) (vector-ref v 0) 0)))))
(define global-now (lambda (t) (if (live? GLOBAL t) (vector-ref GLOBAL 0) 0)))
; why this source may not try now, or ""
(define limited (lambda (src t)
  (begin
    (prune (map-keys FAILS) t)
    (if (< (- GLOBAL-LIMIT 1) (global-now t)) "too many tries from everyone"
      (if (< (- FAIL-LIMIT 1) (fails-of src t)) "too many tries from your address"
        (if (and (= (fails-of src t) 0) (< (- MAX-SOURCES 1) (length (map-keys FAILS)))) "too many tries from everyone"
          ""))))))
(define fail-count (lambda (src t)
  (begin
    (match (map-get FAILS src)
      ((some v) (if (live? v t) (vector-set! v 0 (+ (vector-ref v 0) 1)) (map-set! FAILS src (vector 1 t))))
      ((none) (map-set! FAILS src (vector 1 t))))
    (if (live? GLOBAL t) (vector-set! GLOBAL 0 (+ (vector-ref GLOBAL 0) 1))
      (begin (vector-set! GLOBAL 0 1) (vector-set! GLOBAL 1 t))))))

; ── the login ───────────────────────────────────────────────────────────────
(define last-step (lambda () (match (fs-read-text (string-append DIR "/totp-last")) ((ok s) (str->u64 (trim s))) ((err e) 0u64))))
(define hash-line (lambda () (match (fs-read-text (string-append DIR "/hash")) ((ok s) (trim s)) ((err e) ""))))
(define nonce (lambda () (match (random-bytes 16) ((ok b) (substring (sha256 (bytes->string b)) 0 32)) ((err e) ""))))
; a signed cookie value for now, or "" if signing failed
(define session (lambda ()
  (let (issued (u64->str (now-secs)))
    (let (expiry (u64->str (+ (now-secs) (* 86400u64 (days-u64 DAYS)))))
      (let (n (nonce))
        (match (sign KEY (cat (list "front-session v1\n" HOST "\n" issued "\n" expiry "\n" n)))
          ((ok sig) (cat (list "v1." issued "." expiry "." n "." sig)))
          ((err e) "")))))))
(define days-u64 (lambda (d) (if (= d 0) 0u64 (+ 1u64 (days-u64 (- d 1))))))

; password and code -> "" when both are right (the step is then stored), else why not (never
; which). Both are checked every time, then decided, so the time taken doesn't say whether the
; password was right (lux).
(define check (lambda (password code)
  (let (line (hash-line))
    (if (string=? line "") "no password is set"
      (let (pw-ok (scrypt-check password line))
        (let (step (match (totp-check TOTP code) ((ok s) s) ((err e) 0u64)))
          (if (or (not pw-ok) (not (< (last-step) step))) "wrong password or code"
            (match (fs-write-durable (string-append DIR "/totp-last") (u64->str step))
              ((err e) "the login could not be saved")
              ((ok x) "")))))))))

(define login-post (lambda (from body)
  (let (t (now-secs))
  (let (src (source-key from))
    (if (not (string=? (limited src t) ""))
      (respond "429 Too Many Requests" html (form-page (string-append (limited src t) ": wait a minute.")) "Retry-After: 60\r\n")
      (let (pairs (split-from body (string-ref "&" 0) 0 (list)))
        (let (why (check (form-field pairs "password") (form-field pairs "code")))
          (if (string=? why "")
            (let (v (session))
              (if (string=? v "") (respond "500 Internal Server Error" html (form-page "The session could not be signed.") "")
                (redirect AFTER-LOGIN (cat (list "Set-Cookie: __Host-front=" v "; Path=/; Max-Age=" (num->str (* DAYS 86400))
                  "; Secure; HttpOnly; SameSite=Strict\r\n")))))
            (begin (fail-count src t) (respond "401 Unauthorized" html (form-page why) ""))))))))))

; ── requests ────────────────────────────────────────────────────────────────
(define header-get (lambda (lines i name)
  (if (= i (length lines)) ""
    (let (l (list-get lines i))
      (let (c (string-index l (string-ref ":" 0) 0))
        (if (and (< 0 c) (ci=? (substring l 0 c) name)) (trim (substring l (+ c 1) (string-len l)))
          (header-get lines (+ i 1) name)))))))
(define strip-cr (lambda (l) (if (and (< 0 (string-len l)) (= (s32 (string-ref l (- (string-len l) 1))) 13)) (substring l 0 (- (string-len l) 1)) l)))
(define map-list (lambda (f xs acc) (if (null? xs) acc (map-list f (cdr xs) (list-push acc (f (car xs)))))))

; a whole request -> the response
(define answer (lambda (head body)
  (let (lines (map-list strip-cr (split-from head (string-ref "\n" 0) 0 (list)) (list)))
    (let (rl (split-from (car lines) (string-ref " " 0) 0 (list)))
      (if (not (= (length rl) 3)) (respond "400 Bad Request" "text/plain; charset=utf-8" "bad request\n" "")
        (let (method (list-get rl 0))
          (let (path (list-get rl 1))
            (if (string=? path "/logout")
              (if (not (string=? method "POST")) (respond "200 OK" html logout-page "")
                (if (or (string=? (header-get lines 1 "sec-fetch-site") "same-origin")
                        (string=? (header-get lines 1 "origin") (string-append "https://" (header-get lines 1 "host"))))
                  (redirect "/login" (cat (list CLEAR CLEAR-STORAGE)))
                  (respond "403 Forbidden" "text/plain; charset=utf-8" "not from this site\n" "")))
              (if (not (string=? path "/login")) (respond "404 Not Found" "text/plain; charset=utf-8" "not found\n" "")
                (if (string=? method "POST") (login-post (header-get lines 1 "x-forwarded-for") body)
                  (respond "200 OK" html (form-page "") "")))))))))))

; client -> (vector buf deadline)
(define CL (hash-map))
(define finish (lambda (cid text) (begin (tcp-send cid text) (map-delete! CL cid) (tcp-close cid) "answered")))
(define on-connection (lambda (cid)
  (begin (tcp-activate cid) (tcp-set-active cid "active") (map-set! CL cid (vector "" (+ (now) HEAD-MS))) "connected")))
(define on-data (lambda (e)
  (let (cid (car e))
    (match (map-get CL cid)
      ((none) "dropped")
      ((some s)
        (let (buf (string-append (vector-ref s 0) (bytes->string (car (cdr e)))))
          (let (j (string-index buf "\r\n\r\n"))
            (if (< j 0)
              (if (< MAX-HEAD (string-len buf)) (finish cid (respond "431 Request Header Fields Too Large" "text/plain; charset=utf-8" "too large\n" ""))
                (begin (vector-set! s 0 buf) "head"))
              (let (lines (map-list strip-cr (split-from (substring buf 0 j) (string-ref "\n" 0) 0 (list)) (list)))
                (let (cl (let (h (header-get lines 1 "content-length")) (if (string=? h "") 0 (str->num h))))
                  (if (or (< cl 0) (< MAX-BODY cl)) (finish cid (respond "413 Content Too Large" "text/plain; charset=utf-8" "too large\n" ""))
                    (let (rest (substring buf (+ j 4) (string-len buf)))
                      (if (< (string-len rest) cl) (begin (vector-set! s 0 buf) "body")
                        (finish cid (answer (substring buf 0 j) (substring rest 0 cl))))))))))))))))
(define on-close (lambda (e) (begin (map-delete! CL (car e)) "closed")))
(define expire (lambda (cids t)
  (if (null? cids) "swept"
    (begin
      (match (map-get CL (car cids))
        ((some s) (if (< (vector-ref s 1) t) (finish (car cids) (respond "408 Request Timeout" "text/plain; charset=utf-8" "too slow\n" "")) 0))
        ((none) 0))
      (expire (cdr cids) t)))))
(define on-tick (lambda (name) (expire (map-keys CL) (now))))

; the session key: made here if it doesn't exist yet (the key handler never replaces one), and its
; public half kept in <dir>/session.pub, so a host can put it in the front's session-key without
; anyone reading the key directory
(match (match (key-public KEY) ((ok p) (ok p)) ((err e) (key-new KEY)))
  ((ok p) (fs-write (string-append DIR "/session.pub") (string-append p "\n")))
  ((err x) (error (string-append "no session key " KEY ": " x))))

(if (or (< DAYS 1) (< 30 DAYS)) (error "days is the cookie's life, 1 to 30")
  (if (not (local-path? AFTER-LOGIN)) (error "after-login must be a path on this host: /, then A-Z a-z 0-9 - . _ ~ /, no // or /.")
  (begin (set-interval "sweep" 1000) (tcp-listen (start-arg "listen")))))
