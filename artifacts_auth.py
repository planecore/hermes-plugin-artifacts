"""Authentication helpers for the artifacts server. Stdlib only.

Three ways to sign in, enabled with ARTIFACTS_AUTH (comma-separated, any combination):

  cloudflare  Cloudflare Access in front of the site. The server verifies every Access JWT (RS256,
              against the team's published keys). Owner app = whole host (ARTIFACTS_ACCESS_AUD);
              optional guest app = /share/* with one-time PIN (ARTIFACTS_GUEST_AUD).
  tailscale   `tailscale serve` in front of the site. tailscaled sets Tailscale-User-Login for
              signed-in tailnet users; the header is trusted only on connections from this host.
  password    Built-in owner login at /_login (PBKDF2-SHA256 hash in auth.json) and personal
              invite links for people an artifact is shared with.

Requests from processes on this host (bots) without X-Forwarded-For are always trusted unless
ARTIFACTS_TRUST_HOST=0.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import threading
import time
import urllib.request

try:
    from . import artifacts_lib as lib
except ImportError:  # run as a script
    import artifacts_lib as lib

AUTH_FILE = lib.ROOT / "auth.json"
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
PBKDF2_ROUNDS = 600000


def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---- host detection ------------------------------------------------------------------------
_host_cache = {}


def is_host_address(ip, trusted=()):
    """True when ip is assigned to this machine (the kernel lets us bind to it), i.e. the request
    came from a process on this host. Containers have their own addresses."""
    if ip in trusted:
        return True
    if ip not in _host_cache:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.bind((ip, 0))
            _host_cache[ip] = True
        except OSError:
            _host_cache[ip] = False
    return _host_cache[ip]


# ---- Cloudflare Access ---------------------------------------------------------------------
class CloudflareAccess:
    def __init__(self, team, owner_auds, guest_auds):
        self.team = (team or "").rstrip("/")
        self.owner_auds = set(owner_auds)
        self.guest_auds = set(guest_auds) - self.owner_auds
        self._keys = {}
        self._fetched = 0.0
        self._lock = threading.Lock()

    def keys(self, refresh=False):
        with self._lock:
            age = time.time() - self._fetched
            if self._keys and age < 3600 and not (refresh and age > 60):
                return self._keys
            req = urllib.request.Request(self.team + "/cdn-cgi/access/certs",
                                         headers={"User-Agent": "hermes-artifacts/%s" % lib.VERSION})
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.load(r)
            keys = {}
            for k in data.get("keys", []):
                if k.get("kty") == "RSA":
                    keys[k["kid"]] = (int.from_bytes(b64u(k["n"]), "big"), int.from_bytes(b64u(k["e"]), "big"))
            self._keys, self._fetched = keys, time.time()
            return keys

    def verify(self, token, audiences=None, reject=frozenset()):
        """Claims of a valid, unexpired Access JWT from our team whose aud is in audiences (default:
        the owner app; an empty set accepts any of the team's apps) and not in reject; else None."""
        if not self.team or not token:
            return None
        try:
            h64, p64, s64 = token.split(".")
            header, claims = json.loads(b64u(h64)), json.loads(b64u(p64))
            if header.get("alg") != "RS256":
                return None
            keys = self.keys()
            if header.get("kid") not in keys:
                keys = self.keys(refresh=True)
            n, e = keys[header["kid"]]
            k = (n.bit_length() + 7) // 8
            sig = b64u(s64)
            if len(sig) != k:
                return None
            em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
            t = _SHA256_PREFIX + hashlib.sha256((h64 + "." + p64).encode()).digest()
            expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
            if not hmac.compare_digest(em, expected):
                return None
            now = time.time()
            if claims.get("iss") != self.team or claims.get("exp", 0) < now or claims.get("nbf", 0) > now + 60:
                return None
            aud = claims.get("aud")
            aud = set(aud if isinstance(aud, list) else [aud])
            want = self.owner_auds if audiences is None else audiences
            if want and not (aud & want):
                return None
            if aud & set(reject):
                return None
            return claims
        except Exception:
            return None


def email_of(claims):
    e = (claims or {}).get("email")
    return e.strip().lower() if isinstance(e, str) and e.strip() else None


# ---- built-in login ------------------------------------------------------------------------
_auth_lock = threading.Lock()


def load_auth():
    try:
        return json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_auth(data):
    lib.ROOT.mkdir(parents=True, exist_ok=True)
    tmp = AUTH_FILE.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(str(tmp), str(AUTH_FILE))


def cookie_key():
    """Secret for signing session/invite cookies (created on first use, kept in auth.json)."""
    with _auth_lock:
        data = load_auth()
        if not data.get("cookie_key"):
            data["cookie_key"] = secrets.token_urlsafe(32)
            _save_auth(data)
        return data["cookie_key"].encode()


def hash_password(password, salt=None, rounds=PBKDF2_ROUNDS):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return "pbkdf2_sha256$%d$%s$%s" % (rounds, b64u_enc(salt), b64u_enc(dk))


def check_password(password, stored):
    try:
        algo, rounds, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b64u(salt), int(rounds))
        return hmac.compare_digest(got, b64u(dk))
    except Exception:
        return False


def set_password(password):
    """Store a new owner password hash. Bumps the generation so every existing session ends."""
    if len(password) < 10:
        raise lib.ArtifactError("Use at least 10 characters")
    with _auth_lock:
        data = load_auth()
        data["password"] = hash_password(password)
        data["generation"] = int(data.get("generation", 0)) + 1
        data.setdefault("cookie_key", secrets.token_urlsafe(32))
        _save_auth(data)


def password_configured():
    return bool(load_auth().get("password"))


def sign(payload):
    body = b64u_enc(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    mac = b64u_enc(hmac.new(cookie_key(), body.encode(), hashlib.sha256).digest())
    return body + "." + mac


def unsign(value):
    try:
        body, mac = value.split(".")
        want = b64u_enc(hmac.new(cookie_key(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(mac, want):
            return None
        data = json.loads(b64u(body))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


def owner_session(days):
    return sign({"k": "owner", "g": int(load_auth().get("generation", 0)),
                 "exp": int(time.time() + days * 86400)})


def check_owner_session(value):
    data = unsign(value) if value else None
    return bool(data and data.get("k") == "owner" and data.get("g") == int(load_auth().get("generation", 0)))


class RateLimiter:
    """At most `limit` failed attempts per key in `window` seconds. Attempts in flight count
    against the limit, so parallel guesses can't all slip in before the first failure lands."""

    def __init__(self, limit=5, window=900):
        self.limit, self.window = limit, window
        self._fails = {}
        self._inflight = {}
        self._lock = threading.Lock()

    def _prune(self, key):
        cutoff = time.time() - self.window
        if len(self._fails) > 10000:  # many distinct keys: drop every stale one, bound memory
            for k in [k for k, v in self._fails.items() if not v or v[-1] <= cutoff]:
                del self._fails[k]
        fails = [t for t in self._fails.get(key, []) if t > cutoff]
        if fails:
            self._fails[key] = fails
        else:
            self._fails.pop(key, None)
        return fails

    def begin(self, key):
        """Reserve an attempt. False when the key is over its limit."""
        with self._lock:
            if len(self._prune(key)) + self._inflight.get(key, 0) >= self.limit:
                return False
            self._inflight[key] = self._inflight.get(key, 0) + 1
            return True

    def end(self, key, failed):
        with self._lock:
            n = self._inflight.get(key, 1) - 1
            if n > 0:
                self._inflight[key] = n
            else:
                self._inflight.pop(key, None)
            if failed:
                self._fails.setdefault(key, []).append(time.time())
