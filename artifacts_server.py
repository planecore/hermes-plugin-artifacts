#!/usr/bin/env python3
"""hermes-artifacts server: hosts the web pages and apps your Hermes bots publish.

Stdlib only, Python >= 3.8. Settings come from <root>/config.env and the environment (see
README.md and config.example.env). Run it as its own service, not inside the Hermes gateway.

Routes
  /                          owner dashboard
  /_api/list|remove|visibility|share|unshare   dashboard API (owner; mutations also same-origin)
  /_login, /_logout          built-in owner login (ARTIFACTS_AUTH contains 'password')
  /_invite/<name>/<token>    personal invite link: signs a guest in to one shared artifact
  /<name>/...                private artifact (owner)
  /share/<name>/...          shared artifact: only emails on its share list (and the owner)
  /public/<name>/...         public artifact (no login)
  /_health                   liveness

Who is the owner (any enabled method):
  - a process on this host (a bot) connecting without X-Forwarded-For (ARTIFACTS_TRUST_HOST)
  - tailscale:  a Tailscale-User-Login in ARTIFACTS_TAILSCALE_OWNERS ('*' = any tailnet user),
                only on connections from this host (`tailscale serve`)
  - cloudflare: a valid Access JWT whose email is in ARTIFACTS_OWNER_EMAILS (any app of the team),
                or any email with a token of the owner app (ARTIFACTS_ACCESS_AUD), never the guest app
  - password:   a session cookie from /_login

Who may open /share/<name>/: the owner, or an email on the artifact's unexpired share list,
verified by a Cloudflare guest-app token (one-time PIN), a tailnet login, or the person's
invite link. Public routes only ever serve artifacts flagged public; any dot-segment path is
rejected before routing, so an edge bypass rule on /public/* cannot reach private content.
"""
import html
import http.client
import ipaddress
import json
import mimetypes
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import artifacts_lib as lib  # noqa: E402
import artifacts_auth as auth  # noqa: E402

cfg, cfg_list = lib.cfg, lib.cfg_list
AUTH = lib.AUTH_METHODS
KNOWN_METHODS = {"cloudflare", "tailscale", "password"}
OWNER_EMAILS = {e.lower() for e in cfg_list("ARTIFACTS_OWNER_EMAILS")}
CF = None
if "cloudflare" in AUTH:
    CF = auth.CloudflareAccess(cfg("ARTIFACTS_ACCESS_TEAM"), cfg_list("ARTIFACTS_ACCESS_AUD"),
                               cfg_list("ARTIFACTS_GUEST_AUD"))
TAILSCALE = "tailscale" in AUTH
_ts = [x.lower() for x in cfg_list("ARTIFACTS_TAILSCALE_OWNERS")]
TS_ANY = "*" in _ts
TS_OWNERS = set(_ts) - {"*"} if _ts else set(OWNER_EMAILS)
PASSWORD = "password" in AUTH
TRUST_HOST = cfg("ARTIFACTS_TRUST_HOST", "1").lower() not in ("0", "false", "no", "off")
TRUSTED_LOCAL = set(cfg_list("ARTIFACTS_TRUSTED_LOCAL"))
# Dashboard mutations must come from one of the origins serving it.
ALLOWED_ORIGINS = ({lib.PUBLIC_ORIGIN} | {o.rstrip("/") for o in (
    cfg_list("ARTIFACTS_EXTRA_ORIGINS") + cfg_list("ARTIFACTS_TAILNET_ORIGINS"))}) - {""}
BINDS = cfg_list("ARTIFACTS_BIND", "127.0.0.1")
# Host names this server answers to; anything else is refused (DNS-rebinding protection).
ALLOWED_HOSTS = ({(urllib.parse.urlsplit(o).hostname or "").lower() for o in ALLOWED_ORIGINS}
                 | {b.lower() for b in BINDS} | {"localhost", "127.0.0.1", "::1"}
                 | {h.lower() for h in cfg_list("ARTIFACTS_ALLOWED_HOSTS")}) - {""}
MAX_BODY = int(float(cfg("ARTIFACTS_MAX_BODY_MB", "25")) * 1024 * 1024)
TAILNET_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
SESSION_DAYS = int(cfg("ARTIFACTS_SESSION_DAYS", "30"))
SECURE_COOKIES = lib.PUBLIC_ORIGIN.startswith("https://")
SITE_NAME = cfg("ARTIFACTS_SITE_NAME", "Artifacts")
SENSITIVE_OWNERS = cfg_list("ARTIFACTS_SENSITIVE_OWNERS")
SHARING_ENABLED = bool((CF and CF.guest_auds and CF.owner_auds) or TAILSCALE or PASSWORD)
SESSION_COOKIE, INVITE_COOKIE = "artifacts_session", "artifacts_invite"
OUR_COOKIES = {SESSION_COOKIE, INVITE_COOKIE}
login_limiter = auth.RateLimiter(limit=5, window=900)

HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
               "trailers", "transfer-encoding", "upgrade", "host", "content-length"}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Robots-Tag": "noindex, nofollow, noarchive",
}
SHARED_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
}
NO_ACCESS = "You don't have access to this page. Ask the person who sent you the link to share it with your email."
DASHBOARD = HERE / "dashboard.html"
LOGIN = HERE / "login.html"


class Viewer:
    """Who is asking. owner=True gives full access; otherwise email names a guest."""

    def __init__(self, label, owner=False, email=None, via=""):
        self.label, self.owner, self.email, self.via = label, owner, email, via

    def __repr__(self):
        return self.label


def is_tailnet_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in TAILNET_NETS)


def safe_next(nxt):
    """A same-site path to go to after login, else '/'. Refuses control characters, whitespace and
    backslashes (browsers strip tab/newline, so '/<TAB>/evil.com' would become '//evil.com')."""
    if not nxt or not nxt.isascii() or any(ord(c) < 0x21 or ord(c) == 0x7f or c == "\\" for c in nxt):
        return "/"
    if not nxt.startswith("/") or nxt.startswith("//"):
        return "/"
    u = urllib.parse.urlsplit(nxt)
    return "/" if (u.scheme or u.netloc) else nxt


_INVITE_LOG = re.compile(r"(/_invite/[^/\s]+/)[^\s?\"]+")


def redact(text):
    return _INVITE_LOG.sub(r"\1<token>", text)


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # RFC 9110 field-name
_CTL_BYTES = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
# Control characters in a header value (obs-fold leaves "\r\n " inside it; NUL etc.). HTAB is fine.
_CTL_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def log(msg):
    """Write one log line: invite tokens redacted, control characters escaped (no log forging)."""
    msg = _CONTROL.sub(lambda m: "\\x%02x" % ord(m.group()), redact(str(msg)))
    sys.stderr.write(msg + "\n")


def _ts_is_owner(login):
    login = (login or "").strip().lower()
    return TS_ANY or login in TS_OWNERS


class Handler(BaseHTTPRequestHandler):
    server_version = "hermes-artifacts/%s" % lib.VERSION
    protocol_version = "HTTP/1.1"
    timeout = 60  # seconds a client may stall mid-request (slow-loris)
    extra_headers = None  # per-request headers added to every response (shared routes)

    def log_message(self, fmt, *args):
        log("%s %s" % (self.address_string(), fmt % args))

    def reply(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=None, cache="no-cache",
              cookies=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        extra = dict(self.extra_headers or {}, **(headers or {}))
        for v in list(extra.values()) + list(cookies):
            v = str(v)
            if "\r" in v or "\n" in v or not v.isascii():  # never let a value break the header block
                raise ValueError("unsafe header value")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in extra.items():
            self.send_header(k, v)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, location, code=301, cookies=()):
        self.reply(code, "", headers={"Location": location}, cookies=cookies)

    # ---- request facts -------------------------------------------------------------------
    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k and k not in out:
                out[k] = v
        return out

    def xff(self):
        """Every X-Forwarded-For address, across ALL header lines (proxies such as HAProxy add
        their own line after any the client sent), oldest first."""
        out = []
        for line in self.headers.get_all("X-Forwarded-For") or []:
            out += [x.strip() for x in line.split(",") if x.strip()]
        return out

    def proxied(self):
        """True when any proxy header is present, even an empty one."""
        return self.headers.get_all("X-Forwarded-For") is not None

    def client_key(self):
        """Client address for rate limiting: the address our proxy saw, else the socket peer."""
        xff = self.xff()
        return xff[-1] if xff else self.client_address[0]

    def from_host(self):
        return auth.is_host_address(self.client_address[0], TRUSTED_LOCAL)

    def last_xff(self):
        xff = self.xff()
        return xff[-1] if xff else ""

    def make_cookie(self, name, value, path="/", max_age=None):
        parts = ["%s=%s" % (name, value), "Path=%s" % path, "HttpOnly", "SameSite=Lax"]
        if max_age is not None:
            parts.append("Max-Age=%d" % max_age)
        if SECURE_COOKIES:
            parts.append("Secure")
        return "; ".join(parts)

    # ---- identity ------------------------------------------------------------------------
    def access_token(self):
        # Prefer the header Cloudflare injects for the Access app that matched this path; the
        # cookie is only a fallback (both apps live on one hostname).
        return self.headers.get("Cf-Access-Jwt-Assertion") or self.cookies().get("CF_Authorization")

    def host_viewer(self):
        """Viewer for connections from this host: a tailnet user via `tailscale serve`, or a bot."""
        if not self.from_host():
            return None
        if TAILSCALE:
            # tailscaled sets this for signed-in tailnet users and strips client-supplied copies.
            # Tagged devices carry none and fall through to the other methods. `tailscale serve`
            # puts the tailnet client's address in X-Forwarded-For; another local proxy relaying a
            # client-supplied header won't have a tailnet address there, so it is ignored.
            logins = self.headers.get_all("Tailscale-User-Login") or []
            login = logins[0] if len(logins) == 1 else None
            if login and is_tailnet_ip(self.last_xff()):
                if _ts_is_owner(login):
                    return Viewer("tailnet:" + login, owner=True, via="tailscale")
                return Viewer("tailnet:" + login, email=login.strip().lower(), via="tailscale")
        if TRUST_HOST and not self.proxied():
            return Viewer("local", owner=True, via="host")
        return None

    def cf_owner(self, token):
        """Owner viewer from a Cloudflare token: owner email via any app, or the owner app's aud."""
        if not CF or not token:
            return None
        email = auth.email_of(CF.verify(token, frozenset()))
        if email and email in OWNER_EMAILS:
            return Viewer(email, owner=True, email=email, via="cloudflare")
        claims = CF.verify(token, CF.owner_auds, reject=CF.guest_auds) if CF.owner_auds else None
        if claims is None and not CF.owner_auds and not OWNER_EMAILS:
            claims = CF.verify(token, frozenset(), reject=CF.guest_auds)
        if claims is not None:
            who = claims.get("email") or claims.get("common_name") or claims.get("sub") or "access"
            return Viewer(who, owner=True, email=auth.email_of(claims), via="cloudflare")
        return None

    def password_owner(self):
        if PASSWORD and auth.check_owner_session(self.cookies().get(SESSION_COOKIE)):
            label = sorted(OWNER_EMAILS)[0] if OWNER_EMAILS else "owner"
            return Viewer(label, owner=True, via="password")
        return None

    def owner(self):
        """Owner viewer, or None (owner routes)."""
        v = self.host_viewer()
        if v is not None:
            return v if v.owner else None
        token = self.access_token()
        v = self.cf_owner(token) or self.password_owner()
        if v is None and token:
            self.log_denied(token, "owner-route")
        return v

    def share_viewer(self, name):
        """Viewer allowed on /share/<name>/ (owner or a listed guest), or None."""
        v = self.host_viewer()
        if v is not None:
            return v
        token = self.access_token()
        v = self.cf_owner(token) or self.password_owner()
        if v is not None:
            return v
        if CF and token and CF.guest_auds:
            email = auth.email_of(CF.verify(token, CF.guest_auds))
            if email:
                return Viewer(email, email=email, via="cloudflare")
        if PASSWORD:
            data = auth.unsign(self.cookies().get(INVITE_COOKIE) or "")
            if data and data.get("k") == "invite" and data.get("a") == name:
                entry = lib.read().get(name)
                if lib.invite_id(entry, data.get("e")) == data.get("i"):
                    return Viewer(data["e"], email=data["e"], via="invite")
        if token:
            self.log_denied(token, "share-route")
        return None

    def log_denied(self, token, where):
        try:
            c = json.loads(auth.b64u(token.split(".")[1])) if token else {}
            log("auth DENY %s path=%r aud=%r email=%r iss=%r exp_in=%s header=%s xff=%r" % (
                where, self.path.split("?")[0], c.get("aud"), c.get("email"), c.get("iss"),
                int(c.get("exp", 0) - time.time()) if c and isinstance(c.get("exp", 0), (int, float)) else None,
                bool(self.headers.get("Cf-Access-Jwt-Assertion")), self.xff()))
        except Exception:
            log("auth DENY %s path=%r (unparseable token)" % (where, self.path.split("?")[0]))

    def same_origin(self):
        return (self.headers.get("Origin") or "") in ALLOWED_ORIGINS

    def csrf_ok(self, viewer):
        """POSTs must come from our own pages. Browsers always send Origin on cross-site POSTs, so
        a request without Origin is accepted only from local processes (bots, curl)."""
        if (self.headers.get("Sec-Fetch-Site") or "") == "cross-site":
            return False
        origin = self.headers.get("Origin")
        if origin is None:
            return viewer is not None and viewer.via == "host"
        return origin in ALLOWED_ORIGINS

    def host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
        return host in ALLOWED_HOSTS

    def read_chunked(self):
        """Strictly decode a chunked body (sizes in hex, CRLF everywhere, at most MAX_BODY)."""
        body = bytearray()
        while True:
            line = self.rfile.readline(1026)
            if not line.endswith(b"\r\n") or _CTL_BYTES.search(line[:-2]):
                raise ValueError("bad chunk size line")
            size = line[:-2].split(b";", 1)[0]
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size):
                raise ValueError("bad chunk size")
            n = int(size, 16)
            if len(body) + n > MAX_BODY:
                raise OverflowError
            if n == 0:
                break
            chunk = self.rfile.read(n)
            if len(chunk) != n or self.rfile.read(2) != b"\r\n":
                raise ValueError("bad chunk")
            body += chunk
        for _ in range(64):  # trailers, ignored
            line = self.rfile.readline(8194)
            if line == b"\r\n":
                return bytes(body)
            if not line.endswith(b"\r\n"):
                break
        raise ValueError("bad trailers")

    def read_body(self):
        """Read the whole request body. Returns an error reply tuple, or None when framing is OK.

        The body is always consumed BEFORE answering: an unread body left on a kept-alive
        connection would be parsed as a second request (request smuggling; through a same-host
        proxy that request would even look local). Anything ambiguous closes the connection."""
        h = self.headers
        # http.client silently stops parsing at a header line it can't read (no colon, a name
        # with \x0b, ...) and pushes the rest, Content-Length included, into a "payload". The
        # body would then be left on the connection as a second request: refuse instead.
        if h.defects or h.get_payload() or h.get_unixfrom() \
                or not all(_TOKEN.fullmatch(k) for k in h.keys()) \
                or any(_CTL_VALUE.search(v) for v in h.values()) \
                or len(h.get_all("Host") or []) > 1:
            return 400, "Bad header"
        te, cl = h.get_all("Transfer-Encoding") or [], h.get_all("Content-Length") or []
        if te:
            if cl or len(te) != 1 or te[0].strip(" \t").lower() != "chunked":
                return 400, "Unsupported request framing"
            try:
                self.body = self.read_chunked()
            except OverflowError:
                return 413, "Request body too large"
            except (ValueError, OSError):
                return 400, "Bad chunked body"
            return None
        if len(cl) > 1 or (cl and not re.fullmatch(r"[0-9]{1,15}", cl[0].strip(" \t"))):
            return 400, "Bad Content-Length"
        n = int(cl[0]) if cl else 0
        if n > MAX_BODY:
            return 413, "Request body too large"
        self.body = self.rfile.read(n) if n else b""
        if len(self.body) != n:
            return 400, "Incomplete body"
        return None

    # ---- dispatch ------------------------------------------------------------------------
    def handle_any(self):
        self.body = b""
        bad = self.read_body()
        if bad:
            self.close_connection = True
            return self.reply(*bad)
        if not self.host_ok():
            self.close_connection = True
            return self.reply(421, "Unknown host")
        try:
            self.route()
        except Exception as exc:  # never drop the connection silently
            log("error %s %r: %r" % (self.command, self.path, exc))
            self.close_connection = True
            self._headers_buffer = []  # drop any half-built header block
            try:
                self.reply(500, "Internal error")
            except (OSError, ValueError):
                pass

    do_GET = do_HEAD = do_POST = handle_any

    def route(self):
        url = urllib.parse.urlsplit(self.path)
        raw = url.path
        decoded = urllib.parse.unquote(raw)
        segments = decoded.split("/")
        if ".." in segments or "." in segments or "\\" in decoded or "\x00" in decoded:
            return self.reply(400, "Bad path")
        parts = raw.split("/")  # ['', a, b, ...]
        first = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""

        if first == "_health":
            return self.reply(200, "ok")
        if first == "robots.txt":
            return self.reply(200, "User-agent: *\nDisallow: /\n")
        if first == "public":
            # Reachable without login: serve ONLY artifacts flagged public.
            name = urllib.parse.unquote(parts[2]) if len(parts) > 2 else ""
            art = lib.read().get(name)
            if not name or not art or not art.get("public"):
                return self.reply(404, "Not found")
            prefix = "/public/" + name
            if len(parts) < 4:
                return self.redirect(prefix + "/" + (("?" + url.query) if url.query else ""))
            return self.serve(dict(art, name=name), "/".join(parts[3:]), url.query, prefix)
        if first == "share":
            return self.shared(parts, url)
        if first == "_login":
            return self.login(url)
        if first == "_logout":
            return self.logout()
        if first == "_invite":
            return self.invite(parts)

        user = self.owner()
        if user is None:
            if PASSWORD and self.command in ("GET", "HEAD") and first != "_api":
                nxt = urllib.parse.quote(raw + (("?" + url.query) if url.query else ""), safe="/")
                return self.redirect("/_login?next=" + nxt, code=302)
            return self.reply(403, "Login required")
        if first == "":
            if self.command == "POST":
                return self.reply(405, "Method not allowed")
            return self.dashboard(user)
        if first == "_api":
            return self.api(parts[2] if len(parts) > 2 else "", user)
        art = lib.read().get(first)
        if art is None or art.get("public"):
            # Public artifacts live only under /public/ so each has exactly one URL.
            if art is not None:
                return self.redirect("/public/" + first + "/")
            return self.reply(404, "Artifact not found")
        prefix = "/" + first
        if len(parts) < 3:
            return self.redirect(prefix + "/" + (("?" + url.query) if url.query else ""))
        return self.serve(dict(art, name=first), "/".join(parts[2:]), url.query, prefix)

    def dashboard(self, user):
        shown = user.label[len("tailnet:"):] + " (tailnet)" if user.label.startswith("tailnet:") else user.label
        conf = {
            "siteName": SITE_NAME, "user": shown, "logout": user.via == "password",
            "invites": PASSWORD, "cfGuests": bool(CF and CF.guest_auds), "tailnetGuests": TAILSCALE,
            "sharing": SHARING_ENABLED, "sensitiveOwners": SENSITIVE_OWNERS,
        }
        page = DASHBOARD.read_text(encoding="utf-8")
        page = page.replace("__SITE_NAME__", html.escape(SITE_NAME)).replace("__USER__", html.escape(shown))
        page = page.replace("/*__CONFIG__*/{}", json.dumps(conf).replace("<", "\\u003c"))
        return self.reply(200, page, "text/html; charset=utf-8")

    # ---- built-in login -----------------------------------------------------------------
    def login_page(self, nxt, error="", code=200):
        page = LOGIN.read_text(encoding="utf-8")
        page = page.replace("__SITE_NAME__", html.escape(SITE_NAME)).replace("__NEXT__", html.escape(nxt))
        page = page.replace("__ERROR__", html.escape(error))
        return self.reply(code, page, "text/html; charset=utf-8", headers=SHARED_HEADERS)

    def login(self, url):
        if not PASSWORD:
            return self.reply(404, "Not found")
        qs = urllib.parse.parse_qs(url.query)
        nxt = safe_next((qs.get("next") or ["/"])[0])
        if self.command != "POST":
            if not auth.password_configured():
                return self.login_page(nxt, "No password set yet. On the server run: artifacts set-password", 503)
            return self.login_page(nxt)
        if (self.headers.get("Origin") and not self.same_origin()) or \
                (self.headers.get("Sec-Fetch-Site") or "") == "cross-site":
            return self.reply(403, "Cross-origin request refused")
        form = urllib.parse.parse_qs(self.body[:4096].decode("utf-8", "replace"))
        nxt = safe_next((form.get("next") or [nxt])[0])
        key = self.client_key()
        if not login_limiter.begin(key):  # reserves a slot, so parallel guesses count too
            return self.login_page(nxt, "Too many attempts. Try again in 15 minutes.", 429)
        stored = auth.load_auth().get("password")
        ok = False
        try:
            ok = bool(stored) and auth.check_password((form.get("password") or [""])[0], stored)
        finally:
            login_limiter.end(key, failed=not ok)
        if not ok:
            log("auth DENY login key=%r" % key)
            time.sleep(0.5)
            return self.login_page(nxt, "Wrong password.", 403)
        cookie = self.make_cookie(SESSION_COOKIE, auth.owner_session(SESSION_DAYS), max_age=SESSION_DAYS * 86400)
        return self.redirect(nxt, code=303, cookies=[cookie])

    def logout(self):
        if self.command != "POST":
            return self.reply(405, "Method not allowed")
        if not self.csrf_ok(None):
            return self.reply(403, "Cross-origin request refused")
        return self.redirect("/_login", code=303, cookies=[self.make_cookie(SESSION_COOKIE, "", max_age=0)])

    def invite(self, parts):
        """/_invite/<name>/<token>: set a cookie that opens /share/<name>/ for that person."""
        self.extra_headers = SHARED_HEADERS
        if not PASSWORD:
            return self.reply(404, "Not found")
        name = urllib.parse.unquote(parts[2]) if len(parts) > 2 else ""
        token = urllib.parse.unquote(parts[3]) if len(parts) > 3 else ""
        key = self.client_key()
        if not login_limiter.begin(key):
            return self.reply(429, "Too many attempts. Try again later.")
        email = None
        try:
            email = lib.find_invite(name, token)
        finally:
            login_limiter.end(key, failed=not email)
        if not email:
            return self.reply(403, "This invite link is not valid any more. Ask for a new one.")
        entry = lib.read().get(name)
        exp = lib.active_shares(entry).get(email, {}).get("expires")
        until = time.mktime(time.strptime(exp, "%Y-%m-%dT%H:%M:%S")) if exp else time.time() + 365 * 86400
        value = auth.sign({"k": "invite", "a": name, "e": email, "i": lib.invite_id(entry, email), "exp": int(until)})
        cookie = self.make_cookie(INVITE_COOKIE, value, path="/share/%s/" % name,
                                  max_age=max(0, int(until - time.time())))
        log("shared INVITE %s %r" % (email, name))
        return self.redirect("/share/%s/" % name, code=303, cookies=[cookie])

    # ---- shared --------------------------------------------------------------------------
    def shared(self, parts, url):
        """/share/<name>/...: only for emails on the artifact's share list (or the owner)."""
        self.extra_headers = SHARED_HEADERS
        if not SHARING_ENABLED:
            return self.reply(503, "Sharing is not configured")
        name = urllib.parse.unquote(parts[2]) if len(parts) > 2 else ""
        viewer = self.share_viewer(name)
        if viewer is None:
            return self.reply(403, "Login required" if not PASSWORD else NO_ACCESS)
        art = lib.read().get(name)
        if viewer.owner:
            if not art or art.get("public"):
                return self.reply(404, "Not found")
        elif not lib.may_view_shared(art, viewer.email):
            # Same answer for "no such artifact" and "not shared with you": no name probing.
            log("shared DENY %s %r" % (viewer, name))
            return self.reply(403, NO_ACCESS)
        if self.command == "POST" and not self.csrf_ok(viewer):
            return self.reply(403, "Cross-origin request refused")
        prefix = "/share/" + name
        if len(parts) < 4:
            return self.redirect(prefix + "/" + (("?" + url.query) if url.query else ""))
        log("shared VIEW %s %r" % (viewer, name))
        return self.serve(dict(art, name=name), "/".join(parts[3:]), url.query, prefix, viewer=viewer)

    def serve(self, art, rest, query, prefix, viewer=None):
        if art.get("type") == "proxy":
            return self.proxy(art, rest, query, prefix, viewer)
        if self.command == "POST":
            return self.reply(405, "Method not allowed")
        return self.static(art["name"], rest, public=bool(art.get("public")))

    # ---- static --------------------------------------------------------------------------
    def static(self, name, rest, public=False):
        base = (lib.SITES / name).resolve()
        rel = urllib.parse.unquote(rest) or "index.html"
        target = (base / rel).resolve()
        if base != target and base not in target.parents:
            return self.reply(403, "Forbidden")
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file():
            return self.reply(404, "Not found")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        if target.suffix in (".html", ".webmanifest") or target.name == "sw.js":
            cache = "no-cache" if public else "private, no-cache"
        else:  # never let a shared cache (CDN, proxies) keep non-public files
            cache = "public, max-age=300" if public else "private, max-age=300"
        self.reply(200, target.read_bytes(), ctype, cache=cache)

    # ---- proxy ---------------------------------------------------------------------------
    def proxy(self, art, rest, query, prefix, viewer=None):
        t = urllib.parse.urlsplit(art["target"])
        path = (t.path.rstrip("/") + "/" + rest) + (("?" + query) if query else "")
        body = self.body or None
        # Never forward names with "_" (some backends map them onto "-" names such as
        # Content_Length or X_Artifacts_Viewer; nginx drops them too), hop-by-hop headers, or
        # headers the client listed in Connection.
        listed = {t.strip().lower() for v in (self.headers.get_all("Connection") or []) for t in v.split(",")}
        headers = {k: v for k, v in self.headers.items()
                   if "_" not in k and k.lower() not in HOP_HEADERS and k.lower() not in listed
                   and k.lower() not in ("x-artifacts-viewer", "x-forwarded-prefix")}
        drop = set(OUR_COOKIES)
        if prefix.startswith("/public/") or viewer is not None:
            # Public and shared routes: the backend never gets a visitor's (maybe the owner's)
            # login token, nor identity headers anyone can type on these routes.
            headers = {k: v for k, v in headers.items()
                       if not k.lower().startswith(("cf-access-", "tailscale-"))}
            drop.add("CF_Authorization")
        if viewer is not None:
            headers["X-Artifacts-Viewer"] = viewer.label
        for k in [k for k in headers if k.lower() == "cookie"]:
            kept = [c for c in headers[k].split(";") if c.strip().partition("=")[0] not in drop]
            if kept:
                headers[k] = ";".join(kept)
            else:
                del headers[k]
        headers["X-Forwarded-Prefix"] = prefix
        conn_cls = http.client.HTTPSConnection if t.scheme == "https" else http.client.HTTPConnection
        try:
            conn = conn_cls(t.hostname, t.port, timeout=60)
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except OSError as exc:
            return self.reply(502, "Artifact backend unavailable: %s" % exc.__class__.__name__)
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in HOP_HEADERS or k.lower() in ("server", "date"):
                continue
            if k.lower() == "location" and v.startswith("/") and not v.startswith("//"):
                v = prefix + v
            self.send_header(k, v)
        for k, v in dict(SECURITY_HEADERS, **(self.extra_headers or {})).items():
            if not resp.getheader(k):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        conn.close()

    # ---- dashboard API -------------------------------------------------------------------
    def api(self, action, user):
        if action == "list" and self.command in ("GET", "HEAD"):
            items = sorted(lib.listing(), key=lambda i: i.get("updated", ""), reverse=True)
            return self.reply(200, json.dumps(items, ensure_ascii=False), "application/json; charset=utf-8")
        if action not in ("remove", "visibility", "unshare", "share") or self.command != "POST":
            return self.reply(404, "Not found")
        if not self.csrf_ok(user):
            return self.reply(403, "Cross-origin request refused")
        try:
            data = json.loads(self.body or b"{}")
            name = data["name"]
            if action == "remove":
                lib.remove(name, by=user.label)
                return self.reply(200, "removed")
            if action == "share":
                emails, days = data["emails"], data.get("days")
                if not (isinstance(emails, list) and emails and all(isinstance(e, str) for e in emails)):
                    raise ValueError("emails")
                if days is not None and (isinstance(days, bool) or not isinstance(days, int)):
                    raise ValueError("days")
                shared, invites = lib.share(name, emails, days)
                if invites:
                    return self.reply(200, json.dumps({"url": shared, "invites": invites}),
                                      "application/json; charset=utf-8")
                return self.reply(200, shared)
            if action == "unshare":
                emails = data.get("emails") or None
                if emails is not None and not (isinstance(emails, list) and all(isinstance(e, str) for e in emails)):
                    raise ValueError("emails")
                return self.reply(200, json.dumps(lib.unshare(name, emails)), "application/json; charset=utf-8")
            return self.reply(200, lib.set_visibility(name, bool(data["public"])))
        except (ValueError, KeyError, TypeError):
            return self.reply(400, "Bad request")
        except lib.ArtifactError as exc:
            return self.reply(404, str(exc))


def problems():
    """Configuration mistakes that make the server unsafe or unusable."""
    out = []
    unknown = AUTH - KNOWN_METHODS
    if unknown:
        out.append("ARTIFACTS_AUTH has unknown method(s): %s" % ", ".join(sorted(unknown)))
    if not AUTH & KNOWN_METHODS and not TRUST_HOST:
        out.append("no login method enabled: set ARTIFACTS_AUTH")
    if CF and not CF.team:
        out.append("cloudflare: set ARTIFACTS_ACCESS_TEAM (https://<team>.cloudflareaccess.com)")
    if CF and not CF.owner_auds and not OWNER_EMAILS:
        out.append("cloudflare: set ARTIFACTS_ACCESS_AUD or ARTIFACTS_OWNER_EMAILS, or every user "
                   "of your Access team counts as the owner")
    if TAILSCALE and not TS_ANY and not TS_OWNERS:
        out.append("tailscale: set ARTIFACTS_TAILSCALE_OWNERS (tailnet logins, or '*')")
    return out


def main():
    binds = BINDS
    port = int(cfg("ARTIFACTS_PORT", "8790"))
    for p in problems():
        sys.stderr.write("config WARNING: %s\n" % p)
    if PASSWORD and not auth.password_configured():
        sys.stderr.write("config WARNING: password login enabled but no password set: run `artifacts set-password`\n")
    lib.SITES.mkdir(parents=True, exist_ok=True)
    servers = [ThreadingHTTPServer((b, port), Handler) for b in binds]
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("hermes-artifacts %s listening on %s port %d, root %s, origin %s, auth %s, sharing %s"
          % (lib.VERSION, ", ".join(binds), port, lib.ROOT, lib.PUBLIC_ORIGIN,
             ",".join(sorted(AUTH)) or "host-only", "on" if SHARING_ENABLED else "off"), flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
