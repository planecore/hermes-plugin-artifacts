"""End-to-end tests: throwaway servers on a temp root, a fake Cloudflare Access team, forged tokens.

Run:  python3 tests/test_e2e.py      (needs the `cryptography` package for the Cloudflare part)
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SERVER, CLI = str(REPO / "artifacts_server.py"), str(REPO / "artifacts_cli.py")
PORT = int(os.environ.get("ARTIFACTS_TEST_PORT", "18791"))
ORIGIN = "https://artifacts.example.test"
fails = []


def check(name, cond, info=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  -> %s" % (info,)))
    if not cond:
        fails.append(name)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def request(path, token=None, method="GET", edge=True, origin=None, cookie=None, body=None, headers=None,
            ctype="application/json"):
    h = dict(headers or {})
    if edge:
        h["X-Forwarded-For"] = "203.0.113.9"  # looks like it came through a proxy, not a local bot
    if token:
        h["Cf-Access-Jwt-Assertion"] = token
    if cookie:
        h["Cookie"] = cookie
    if origin:
        h["Origin"] = origin
    data = None
    if method == "POST":
        data = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        h["Content-Type"] = ctype
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method, headers=h, data=data)
    try:
        r = urllib.request.build_opener(NoRedirect).open(req, timeout=10)
        return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


def make_root():
    root = tempfile.mkdtemp(prefix="artifacts-test-", dir=os.environ.get("TMPDIR"))
    for n, text in (("secret", "SECRET PAGE"), ("other", "OTHER PAGE"), ("pub", "PUB")):
        os.makedirs(root + "/sites/" + n)
        Path(root + "/sites/%s/index.html" % n).write_text(text)
    reg = {n: {"type": "static", "title": n, "description": "", "public": n == "pub", "owner": "t",
               "created": "x", "updated": "x"} for n in ("secret", "other", "pub")}
    Path(root + "/registry.json").write_text(json.dumps(reg))
    return root


class Server:
    def __init__(self, root, **env):
        self.env = dict(os.environ, ARTIFACTS_ROOT=root, ARTIFACTS_BIND="127.0.0.1", ARTIFACTS_PORT=str(PORT),
                        ARTIFACTS_PUBLIC_ORIGIN=ORIGIN, ARTIFACTS_TRUSTED_LOCAL="", **env)
        for k, v in list(self.env.items()):
            if v is None:
                del self.env[k]

    def cli(self, *a, stdin=None):
        return subprocess.run([sys.executable, CLI] + list(a), env=self.env, capture_output=True, text=True,
                              input=stdin)

    def __enter__(self):
        self.p = subprocess.Popen([sys.executable, SERVER], env=self.env, stderr=subprocess.PIPE, text=True)
        for _ in range(50):
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/_health" % PORT, timeout=1)
                return self
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("server did not start: " + self.p.stderr.read())

    def __exit__(self, *exc):
        self.p.terminate()
        self.p.wait()
        self.log = self.p.stderr.read()


# ---------------------------------------------------------------------------------------------
def test_cloudflare():
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError:
        print("SKIP cloudflare tests (pip install cryptography)")
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pn = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "kid": "k1", "n": b64u(pn.n.to_bytes(256, "big")),
                      "e": b64u(pn.e.to_bytes(3, "big"))}]}

    class J(BaseHTTPRequestHandler):
        def do_GET(self):
            b = json.dumps(jwks).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass

    js = HTTPServer(("127.0.0.1", 0), J)
    threading.Thread(target=js.serve_forever, daemon=True).start()
    team = "http://127.0.0.1:%d" % js.server_port
    OWNER, GUEST, BOSS = "owneraud", "guestaud", "boss@example.org"

    def tok(email, aud, k=key, exp=3600, iss=team):
        h = b64u(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
        p = b64u(json.dumps({"iss": iss, "aud": [aud], "email": email, "exp": time.time() + exp,
                             "nbf": time.time() - 5}).encode())
        s = k.sign((h + "." + p).encode(), padding.PKCS1v15(), hashes.SHA256())
        return h + "." + p + "." + b64u(s)

    root = make_root()
    env = dict(ARTIFACTS_AUTH="cloudflare", ARTIFACTS_ACCESS_TEAM=team, ARTIFACTS_ACCESS_AUD=OWNER,
               ARTIFACTS_GUEST_AUD=GUEST, ARTIFACTS_OWNER_EMAILS=BOSS)
    srv = Server(root, **env)
    alice_g, bob_g, mallory_g = tok("Alice@Example.com", GUEST), tok("bob@example.com", GUEST), tok("mallory@evil.com", GUEST)
    owner_t = tok("someone@x.com", OWNER)
    with srv:
        print(srv.cli("share", "secret", "alice@example.com").stdout.strip())
        print(srv.cli("share", "secret", "bob@example.com", "--days", "1").stdout.strip())
        r = srv.cli("share", "secret", "not-an-email"); check("CLI rejects bad email", r.returncode != 0, r)
        r = srv.cli("share", "pub", "a@b.co"); check("CLI refuses to share a public artifact", r.returncode != 0, r)
        r = srv.cli("share", "share", "a@b.co"); check("CLI: nonexistent", r.returncode != 0)
        r = srv.cli("share", "secret", "carl@example.com"); check("no invite links without password auth", "invite" not in r.stdout, r.stdout)
        srv.cli("unshare", "secret", "carl@example.com")

        s, b, h = request("/share/secret/", alice_g); check("alice (mixed-case email) can view", s == 200 and "SECRET" in b, (s, b))
        check("shared response has noindex/noarchive", "noarchive" in h.get("X-Robots-Tag", ""), h)
        check("shared response denies framing", h.get("X-Frame-Options") == "DENY", h)
        check("shared html not publicly cacheable", h.get("Cache-Control", "").startswith("private"), h)
        s, b, _ = request("/share/secret/", bob_g); check("bob can view", s == 200, s)
        s, b, _ = request("/share/secret/", mallory_g); check("non-listed email denied", s == 403 and "SECRET" not in b, (s, b))
        s2, b2, _ = request("/share/nope/", mallory_g); check("unknown name looks identical to denied", (s2, b2) == (s, b), (s2, b2))
        s, b, _ = request("/share/other/", alice_g); check("alice cannot open an unshared artifact via /share/", s == 403, s)
        s, b, _ = request("/share/secret/", None); check("no token -> 403", s == 403, s)
        s, b, _ = request("/share/secret/", tok("alice@example.com", GUEST, k=other)); check("forged signature denied", s == 403, s)
        s, b, _ = request("/share/secret/", tok("alice@example.com", GUEST, exp=-10)); check("expired token denied", s == 403, s)
        s, b, _ = request("/share/secret/", tok("alice@example.com", GUEST, iss="https://evil.cloudflareaccess.com")); check("wrong issuer denied", s == 403, s)
        s, b, _ = request("/share/secret/", cookie="CF_Authorization=" + alice_g); check("cookie fallback works", s == 200, s)
        s, b, _ = request("/share/pub/", alice_g); check("public artifact not served on /share/", s == 403, s)

        for p in ("/", "/_api/list", "/secret/", "/other/"):
            s, b, _ = request(p, alice_g); check("guest token refused on %s" % p, s == 403 and "SECRET" not in b and "OTHER" not in b, (s, b[:60]))
        s, b, _ = request("/_api/visibility", alice_g, method="POST", origin=ORIGIN); check("guest cannot change visibility", s == 403, s)
        s, b, _ = request("/_api/unshare", alice_g, method="POST", origin=ORIGIN); check("guest cannot unshare", s == 403, s)
        s, b, _ = request("/secret/", owner_t); check("owner-app token sees private route", s == 200 and "SECRET" in b, s)
        s, b, _ = request("/_api/list", owner_t); check("owner list shows shared_with", s == 200 and "alice@example.com" in b and "/share/secret/" in b, b[:200])
        check("list never leaks invite hashes", '"invite"' not in b, b[:300])
        s, b, _ = request("/share/secret/", edge=False); check("local bot can view shared", s == 200, s)
        s, b, _ = request("/", owner_t); check("dashboard renders config", s == 200 and "const CONFIG = {" in b and "__CONFIG__" not in b, b[:100])
        mo_g, mo_o, mo_x = tok("Boss@Example.org", GUEST), tok(BOSS, OWNER), tok(BOSS, "some-other-app")
        for t, lbl in ((mo_g, "guest-app"), (mo_o, "owner-app"), (mo_x, "other-app")):
            s, b, _ = request("/secret/", t); check("owner email via %s token sees private" % lbl, s == 200 and "SECRET" in b, s)
            s, b, _ = request("/", t); check("owner email via %s token sees dashboard" % lbl, s == 200, s)
            s, b, _ = request("/share/other/", t); check("owner email via %s token sees unshared /share/ page" % lbl, s == 200 and "OTHER" in b, s)
        s, b, _ = request("/secret/", tok(BOSS, GUEST, k=other)); check("forged owner-email token denied", s == 403, s)
        s, b, _ = request("/secret/", tok(BOSS, GUEST, iss="https://evil.cloudflareaccess.com")); check("owner email from other team denied", s == 403, s)
        s, b, _ = request("/secret/", tok(BOSS + ".evil.com", GUEST)); check("lookalike owner email denied", s == 403, s)
        s, b, _ = request("/_login"); check("no /_login without password auth", s == 404, s)
        s, b, _ = request("/secret/", cookie="artifacts_session=x.y"); check("session cookie ignored without password auth", s == 403, s)

        def post(path, token, body, origin=ORIGIN):
            s, b, _ = request(path, token, method="POST", origin=origin, body=body)
            return s, b
        s, b = post("/_api/share", mo_g, {"name": "other", "emails": ["Carol@Example.com"], "days": 7}); check("owner shares via API", s == 200 and "/share/other/" in b, (s, b))
        s, b, _ = request("/share/other/", tok("carol@example.com", GUEST)); check("carol can view after API share", s == 200, s)
        s, b = post("/_api/share", alice_g, {"name": "other", "emails": ["alice@example.com"]}); check("guest cannot share via API", s == 403, (s, b))
        s, b = post("/_api/share", mo_g, {"name": "other", "emails": ["x@y.co"]}, origin="https://evil.com"); check("cross-origin share refused", s == 403, (s, b))
        s, b = post("/_api/share", mo_g, {"name": "other", "emails": ["nope"]}); check("bad email refused", s >= 400, (s, b))
        s, b = post("/_api/share", mo_g, {"name": "other", "emails": "a@b.co"}); check("non-list emails refused", s == 400, (s, b))
        s, b = post("/_api/share", mo_g, {"name": "other", "emails": ["a@b.co"], "days": "7"}); check("string days refused", s == 400, (s, b))
        s, b = post("/_api/share", mo_g, {"name": "pub", "emails": ["a@b.co"]}); check("public artifact cannot be shared", s >= 400, (s, b))
        s, b = post("/_api/unshare", mo_g, {"name": "other", "emails": ["carol@example.com"]}); check("owner removes one person", s == 200 and "carol" not in b, (s, b))
        s, b, _ = request("/share/other/", tok("carol@example.com", GUEST)); check("carol denied after removal", s == 403, s)

        for p in ("/share/secret/../other/", "/share/%2e%2e/other/", "/share/secret/..%2f..%2fother/",
                  "/share/../_api/list", "/share/secret/%2e%2e/%2e%2e/registry.json", "/public/../secret/"):
            s, b, _ = request(p, alice_g); check("path trick %s blocked" % p, s in (400, 403, 404) and "OTHER" not in b and "shared_with" not in b and "SECRET" not in b, (s, b[:80]))
        s, b, h = request("/share/secret", alice_g); check("no-slash redirect", s == 301 and h.get("Location") == "/share/secret/", (s, h.get("Location")))
        s, b, _ = request("/public/pub/"); check("public page open without login", s == 200 and b == "PUB", (s, b))
        s, b, _ = request("/public/secret/"); check("private page not on /public/", s == 404, s)

        # Redeploy keeps the share list
        site = Path(root) / "src"; site.mkdir(); (site / "index.html").write_text("SECRET V2")
        r = srv.cli("deploy", "secret", str(site)); check("redeploy works", r.returncode == 0, r)
        s, b, _ = request("/share/secret/", bob_g); check("redeploy keeps shares", s == 200 and "V2" in b, (s, b))

        print(srv.cli("unshare", "secret", "alice@example.com").stdout.strip())
        s, b, _ = request("/share/secret/", alice_g); check("revoked alice denied", s == 403, s)
        s, b, _ = request("/share/secret/", bob_g); check("bob still allowed", s == 200, s)
        r = json.loads(Path(root + "/registry.json").read_text())
        r["secret"]["shared_with"]["bob@example.com"]["expires"] = "2000-01-01T00:00:00"
        Path(root + "/registry.json").write_text(json.dumps(r))
        s, b, _ = request("/share/secret/", bob_g); check("expired share denied", s == 403, s)
        srv.cli("unshare", "secret")

    env2 = dict(env, ARTIFACTS_GUEST_AUD=None)
    with Server(root, **env2) as srv2:
        srv2.cli("share", "secret", "alice@example.com")
        s, b, _ = request("/share/secret/", alice_g); check("sharing disabled without guest aud", s == 503, s)
        s, b, _ = request("/secret/", alice_g); check("...and guest token still not owner (aud mismatch)", s == 403, s)
    shutil.rmtree(root)
    js.shutdown()


# ---------------------------------------------------------------------------------------------
def test_password_and_tailscale():
    root = make_root()
    srv = Server(root, ARTIFACTS_AUTH="password,tailscale", ARTIFACTS_OWNER_EMAILS="boss@example.org",
                 ARTIFACTS_TAILSCALE_OWNERS="boss@example.org", ARTIFACTS_TRUST_HOST="0")
    r = srv.cli("set-password", stdin="short\n"); check("short password refused", r.returncode != 0, r)
    r = srv.cli("set-password", stdin="correct horse battery\n"); check("set-password works", r.returncode == 0, r)
    auth_file = Path(root) / "auth.json"
    check("auth.json is 0600", oct(auth_file.stat().st_mode & 0o777) == "0o600", oct(auth_file.stat().st_mode))
    check("password not stored in plain text", "correct horse" not in auth_file.read_text())
    with srv:
        s, b, h = request("/secret/"); check("anonymous -> login redirect", s == 302 and h.get("Location", "").startswith("/_login?next=/secret/"), (s, h.get("Location")))
        s, b, _ = request("/_api/list"); check("anonymous API -> 403", s == 403, s)
        s, b, _ = request("/secret/", edge=False); check("ARTIFACTS_TRUST_HOST=0 disables local trust", s in (302, 403), s)
        s, b, _ = request("/_login"); check("login page renders", s == 200 and 'name="password"' in b, s)

        def login(pw, nxt="/secret/", origin=ORIGIN):
            body = urllib.parse.urlencode({"password": pw, "next": nxt}).encode()
            return request("/_login", method="POST", body=body, origin=origin, ctype="application/x-www-form-urlencoded")
        s, b, h = login("wrong"); check("wrong password refused", s == 403 and "Set-Cookie" not in h, s)
        s, b, h = login("correct horse battery", origin="https://evil.com"); check("cross-origin login refused", s == 403, s)
        s, b, h = login("correct horse battery", nxt="//evil.com/"); check("open redirect blocked", s == 303 and h.get("Location") == "/", h.get("Location"))
        s, b, h = login("correct horse battery")
        cookie = (h.get("Set-Cookie") or "").split(";")[0]
        check("login sets a secure HttpOnly cookie", s == 303 and "HttpOnly" in h.get("Set-Cookie", "") and "Secure" in h.get("Set-Cookie", ""), h.get("Set-Cookie"))
        check("login redirects to next", h.get("Location") == "/secret/", h.get("Location"))
        s, b, _ = request("/secret/", cookie=cookie); check("session opens private page", s == 200 and "SECRET" in b, s)
        s, b, _ = request("/", cookie=cookie); check("session opens dashboard with sign out", s == 200 and '"logout": true' in b, b[:80])
        s, b, _ = request("/secret/", cookie=cookie[:-3] + "abc"); check("tampered session refused", s == 302, s)
        s, b, _ = request("/_api/share", method="POST", cookie=cookie, origin=ORIGIN, body={"name": "secret", "emails": ["dan@example.com"]})
        inv = json.loads(b).get("invites", {}).get("dan@example.com", "") if s == 200 else ""
        check("API share returns an invite link", inv.startswith(ORIGIN + "/_invite/secret/"), (s, b))

        r = srv.cli("share", "secret", "erin@example.com", "--days", "3")
        link = [l.split(": ", 1)[1] for l in r.stdout.splitlines() if l.startswith("invite for erin@example.com")]
        check("CLI share prints an invite link", bool(link), r.stdout)
        path = link[0][len(ORIGIN):] if link else "/_invite/secret/x"
        s, b, _ = request("/share/secret/"); check("guest without invite refused", s == 403 and "SECRET" not in b, s)
        s, b, h = request(path)
        icookie = (h.get("Set-Cookie") or "").split(";")[0]
        check("invite link sets cookie scoped to the artifact", s == 303 and "Path=/share/secret/" in h.get("Set-Cookie", ""), h.get("Set-Cookie"))
        s, b, _ = request("/share/secret/", cookie=icookie); check("invited guest can view", s == 200 and "SECRET" in b, s)
        s, b, _ = request("/secret/", cookie=icookie); check("invite cookie is not owner", s == 302, s)
        s, b, _ = request("/share/other/", cookie=icookie); check("invite cookie only opens its own artifact", s == 403, s)
        s, b, _ = request("/_invite/secret/not-a-real-token"); check("bad invite token refused", s == 403, s)
        s, b, _ = request("/_invite/other/" + path.rsplit("/", 1)[1]); check("invite token bound to its artifact", s == 403, s)
        srv.cli("share", "secret", "erin@example.com")  # re-share: new link, old one dies
        s, b, _ = request("/share/secret/", cookie=icookie); check("re-share invalidates old invite cookie", s == 403, s)
        s, b, _ = request(path); check("re-share invalidates old invite link", s == 403, s)
        srv.cli("unshare", "secret", "dan@example.com")

        # tailscale serve: connection from this host + Tailscale-User-Login
        ts = lambda who: {"Tailscale-User-Login": who, "X-Forwarded-For": "100.101.102.103"}  # via tailscale serve
        s, b, _ = request("/secret/", edge=False, headers=ts("boss@example.org")); check("tailnet owner opens private page", s == 200, s)
        s, b, _ = request("/secret/", edge=False, headers=ts("zed@example.com")); check("other tailnet user is not owner", s in (302, 403), s)
        s, b, _ = request("/secret/", headers={"Tailscale-User-Login": "boss@example.org"}); check("Tailscale header from a non-tailnet client address ignored", s == 302, s)
        out = raw(b"GET /secret/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nTailscale-User-Login: boss@example.org\r\n"
                  b"X-Forwarded-For: 100.100.1.1\r\nX-Forwarded-For: 8.8.8.8\r\n\r\n")
        check("client-supplied tailnet XFF line before the proxy's line ignored", "SECRET" not in out and not out.startswith("HTTP/1.1 200"), out[:80])
        body = urllib.parse.urlencode({"password": "correct horse battery", "next": "/\u2028x"}).encode()
        s, b, h = request("/_login", method="POST", body=body, origin=ORIGIN, ctype="application/x-www-form-urlencoded",
                          headers={"X-Forwarded-For": "198.51.100.9"}, edge=False)
        check("non-ASCII next falls back to / and login still works", s == 303 and h.get("Location") == "/" and "artifacts_session" in h.get("Set-Cookie", ""), (s, h.get("Location")))
        srv.cli("share", "other", "zed@example.com")
        s, b, _ = request("/share/other/", edge=False, headers=ts("zed@example.com")); check("tailnet user opens page shared with them", s == 200 and "OTHER" in b, s)
        s, b, _ = request("/share/secret/", edge=False, headers=ts("zed@example.com")); check("tailnet user denied unshared page", s == 403, s)

        s, b, h = request("/_logout", method="POST", cookie=cookie, origin=ORIGIN); check("logout clears cookie", s == 303 and "Max-Age=0" in h.get("Set-Cookie", ""), h.get("Set-Cookie"))
        r = srv.cli("set-password", stdin="another long password\n")
        s, b, _ = request("/secret/", cookie=cookie); check("password change ends old sessions", s == 302, s)
        for _ in range(6):
            s, b, _ = login("nope")
        check("login rate limited", s == 429, s)
        s, b, h = request("/_login", method="POST", origin=ORIGIN, ctype="application/x-www-form-urlencoded",
                          body=b"password=x&next=%2F%0d%0aX-Injected%3A%20yes", headers={"X-Forwarded-For": "198.51.100.7"}, edge=False)
        check("CRLF in next does not inject a header", "X-Injected" not in str(h), str(h)[:200])

    # Parallel guesses must not slip past the limit
    with Server(root, ARTIFACTS_AUTH="password", ARTIFACTS_TRUST_HOST="0") as srv4:
        codes = []
        def guess():
            body = urllib.parse.urlencode({"password": "wrong-guess", "next": "/"}).encode()
            codes.append(request("/_login", method="POST", body=body, origin=ORIGIN,
                                 ctype="application/x-www-form-urlencoded", headers={"X-Forwarded-For": "192.0.2.50"}, edge=False)[0])
        threads = [threading.Thread(target=guess) for _ in range(20)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        check("parallel guesses capped at 5", codes.count(403) <= 5 and codes.count(429) >= 15, sorted(codes))
        for nxt, label in (("/\t/evil.com", "tab"), ("/\\evil.com", "backslash"), ("https://evil.com", "absolute")):
            body = urllib.parse.urlencode({"password": "another long password", "next": nxt}).encode()
            s, b, h = request("/_login", method="POST", body=body, origin=ORIGIN, ctype="application/x-www-form-urlencoded",
                              headers={"X-Forwarded-For": "192.0.2.%d" % (60 + len(label))}, edge=False)
            check("open redirect via %s blocked" % label, s == 303 and h.get("Location") == "/", (s, h.get("Location")))

    # Tailscale header must be ignored when tailscale auth is off
    with Server(root, ARTIFACTS_AUTH="password", ARTIFACTS_TRUST_HOST="0") as srv3:
        s, b, _ = request("/secret/", headers={"Tailscale-User-Login": "boss@example.org"}); check("Tailscale header ignored when tailscale auth is off", s == 302, s)
        r = srv3.cli("status"); check("status reports problems/answers", "server:    answering" in r.stdout, r.stdout)
    shutil.rmtree(root)


def raw(data, wait=1.5):
    """Send raw bytes on one connection and return everything the server answers."""
    import socket
    s = socket.create_connection(("127.0.0.1", PORT), timeout=wait)
    s.sendall(data)
    out = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    s.close()
    return out.decode("latin-1")


def test_hardening():
    root = make_root()
    seen = {}

    class Echo(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["headers"] = {k.lower(): v for k, v in self.headers.items()}
            seen["pairs"] = [(k.lower(), v) for k, v in self.headers.items()]
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    echo = HTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    srv = Server(root, ARTIFACTS_AUTH="password")  # default: trust local processes
    srv.cli("proxy", "echo", "http://127.0.0.1:%d" % echo.server_port, "--public")
    with srv:
        inner = json.dumps({"name": "secret", "public": True}).encode()
        smuggled = (b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\n\r\n" % len(inner)) + inner
        out = raw(b"POST /anything HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.9\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(smuggled) + smuggled)
        reg = json.loads(Path(root + "/registry.json").read_text())
        check("smuggled request in an unread body is not executed", not reg["secret"].get("public"), out[:300])
        check("...only one response sent", out.count("HTTP/1.") == 1, out[:300])
        out = raw(b"POST /anything HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.9\r\nTransfer-Encoding: chunked\r\n\r\n"
                  + b"%x\r\n" % len(smuggled) + smuggled + b"\r\n0\r\n\r\n")
        reg = json.loads(Path(root + "/registry.json").read_text())
        check("smuggled request inside a chunked body is not executed", not reg["secret"].get("public") and out.count("HTTP/1.") == 1, out[:300])
        body = json.dumps({"name": "other", "public": False}).encode()
        out = raw(b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                  + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
        check("well-formed chunked body works (Go proxies send these)", out.startswith("HTTP/1.1 200"), out[:80])
        for bad, label in ((b"Transfer-Encoding: chunked\r\nContent-Length: 5", "TE + CL"),
                           (b"Transfer-Encoding: gzip, chunked", "TE list"),
                           (b"Transfer-Encoding : chunked", "space before colon"),
                           (b"Content-Length: \xb2", "non-ASCII digit"),
                           (b"Host: 127.0.0.1\r\nContent-Length: 0", "duplicate Host")):
            out = raw(b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\n" + bad + b"\r\n\r\nzz\r\n0\r\n\r\n")
            check("framing %s refused with 400" % label, out.startswith("HTTP/1.1 400"), out[:80])
        out = raw(b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
        check("malformed chunk refused", out.startswith("HTTP/1.1 400"), out[:80])
        # A proxy that appends its own X-Forwarded-For line must not let the client's line decide
        out = raw(b"GET /secret/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nX-Forwarded-For: \r\nX-Forwarded-For: 8.8.8.8\r\n\r\n")
        check("empty first X-Forwarded-For line is still proxied (not local)", not out.startswith("HTTP/1.1 200") and "SECRET" not in out, out[:80])
        raw(b"GET /x\x1b[31mFAKE\rINJ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        for junk, label in ((b"X: a\r\nfoo\r\n", "line without colon"), (b"Content-Length\x0b: 5\r\n", "name with \\x0b"),
                            (b"X: y\r\n\tContent-Length: 5\r\n", "obs-fold"), (b"X: a\x00b\r\n", "NUL in value")):
            inner2 = b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n\r\n" % len(inner) + inner
            out = raw(b"POST /anything HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.9\r\n" + junk
                      + b"Content-Length: %d\r\n\r\n" % len(inner2) + inner2)
            reg = json.loads(Path(root + "/registry.json").read_text())
            check("header %s refused, hidden body not executed" % label,
                  out.startswith("HTTP/1.1 400") and out.count("HTTP/1.") == 1 and not reg["secret"].get("public"), out[:120])
        for cl in (b"-1", b"abc", b"5\r\nContent-Length: 7"):
            out = raw(b"POST /_api/visibility HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + cl + b"\r\n\r\nhello!!")
            check("bad Content-Length %r refused" % cl[:6], out.startswith("HTTP/1.1 400"), out[:80])
        out = raw(b"GET /_api/list HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n")
        check("unknown Host refused (DNS rebinding)", out.startswith("HTTP/1.1 421") and "secret" not in out, out[:80])
        s, b, _ = request("/_api/list", edge=False); check("local bot still owner", s == 200, s)
        s, b, _ = request("/_api/visibility", method="POST", edge=False, origin="https://evil.example",
                          body={"name": "secret", "public": True}); check("local POST with foreign Origin refused", s == 403, s)
        s, b, _ = request("/_api/visibility", method="POST", edge=False, headers={"Sec-Fetch-Site": "cross-site"},
                          body={"name": "secret", "public": True}); check("cross-site fetch refused", s == 403, s)
        s, b, _ = request("/_api/visibility", method="POST", edge=False, body={"name": "other", "public": False})
        check("local bot POST without Origin still works", s == 200, (s, b))
        request("/public/echo/", cookie="CF_Authorization=tok; keep=1; artifacts_session=x",
                headers={"Cf-Access-Jwt-Assertion": "tok", "X_Artifacts_Viewer": "evil@x.com",
                         "Cf-Access-Authenticated-User-Email": "boss@example.org", "Content_Length": "99",
                         "x-forwarded-prefix": "//evil.example"})
        h = seen.get("headers", {})
        prefixes = [v for k, v in seen.get("pairs", []) if k == "x-forwarded-prefix"]
        check("client X-Forwarded-Prefix (any casing) replaced", prefixes == ["/public/echo"], prefixes)
        check("public proxy gets no Cloudflare identity headers", not any(k.startswith("cf-access-") for k in h), h)
        check("underscore header names never forwarded", not any("_" in k for k in h), h)
        check("public proxy gets no Access token", "cf-access-jwt-assertion" not in h and "CF_Authorization" not in h.get("cookie", ""), h)
        check("public proxy keeps other cookies, drops ours", "keep=1" in h.get("cookie", "") and "artifacts_session" not in h.get("cookie", ""), h.get("cookie"))
        check("spoofed X_Artifacts_Viewer stripped", not any(k.replace("_", "-") == "x-artifacts-viewer" for k in h), h)
    check("control characters escaped in the log", "\x1b" not in srv.log and "\\x1b" in srv.log, srv.log[-300:])
    shutil.rmtree(root)
    echo.shutdown()


if __name__ == "__main__":
    test_cloudflare()
    test_password_and_tailscale()
    test_hardening()
    print("\nFAILED (%d): %s" % (len(fails), fails) if fails else "\nALL PASSED")
    sys.exit(1 if fails else 0)
