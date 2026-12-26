"""Shared artifact operations (CLI, server and Hermes tools). Stdlib only, Python >= 3.8.

Layout under the artifacts root (ARTIFACTS_ROOT, default ~/artifacts):
  config.env               settings (KEY=VALUE lines; environment variables override them)
  auth.json                built-in login: password hash + cookie key (mode 0600, server-managed)
  registry.json            {name: {title, description, type, target?, public, owner, created, updated,
                                   shared_with?}}
  sites/<name>/            files of static artifacts
  trash/<name>-<stamp>/    removed or replaced versions (last KEEP_VERSIONS kept per name)

URLs (ORIGIN = ARTIFACTS_PUBLIC_ORIGIN):
  private  ORIGIN/<name>/          owner only (Cloudflare Access, tailnet owner, or built-in login)
  shared   ORIGIN/share/<name>/    only the emails on the artifact's shared_with list
  public   ORIGIN/public/<name>/   anyone with the link

shared_with entries: {email: {"added": iso, "expires": iso|null, "invite": sha256-hex?}}
"""
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import time
from contextlib import contextmanager
from pathlib import Path

VERSION = "1.0.0"


def _parse_env_file(path):
    out = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k] = v
    return out


ROOT = Path(os.environ.get("ARTIFACTS_ROOT") or (Path.home() / "artifacts")).expanduser()
CONFIG_FILE = ROOT / "config.env"
_FILE_CONFIG = _parse_env_file(CONFIG_FILE)


def cfg(key, default=""):
    """Setting from the environment, then <root>/config.env, then default."""
    v = os.environ.get(key)
    if v is None:
        v = _FILE_CONFIG.get(key)
    return default if v is None else v


def cfg_list(key, default=""):
    return [x.strip() for x in cfg(key, default).split(",") if x.strip()]


SITES = ROOT / "sites"
TRASH = ROOT / "trash"
REGISTRY = ROOT / "registry.json"
LOCK = ROOT / ".lock"
PUBLIC_ORIGIN = cfg("ARTIFACTS_PUBLIC_ORIGIN", "http://127.0.0.1:%s" % cfg("ARTIFACTS_PORT", "8790")).rstrip("/")
AUTH_METHODS = {m.lower() for m in cfg_list("ARTIFACTS_AUTH", "password")}
INVITES_ENABLED = "password" in AUTH_METHODS
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
RESERVED = {"public", "share", "api", "admin", "_api", "_health", "_login", "_logout", "_invite",
            "favicon.ico", "robots.txt"}
EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                      r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
KEEP_VERSIONS = 3


class ArtifactError(Exception):
    pass


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def url(name, public=None):
    if public is None:
        public = bool(read().get(name, {}).get("public"))
    return "%s/%s%s/" % (PUBLIC_ORIGIN, "public/" if public else "", name)


def shared_url(name):
    return "%s/share/%s/" % (PUBLIC_ORIGIN, name)


def invite_url(name, token):
    return "%s/_invite/%s/%s" % (PUBLIC_ORIGIN, name, token)


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def norm_email(email):
    e = (email or "").strip().lower()
    if not EMAIL_RE.match(e) or len(e) > 254:
        raise ArtifactError("Invalid email %r" % email)
    return e


def active_shares(entry, at=None):
    """{email: info} of the entry's shares that have not expired."""
    at = at or now()
    return {e: i for e, i in (entry.get("shared_with") or {}).items()
            if not i.get("expires") or i["expires"] > at}


def may_view_shared(entry, email):
    """True when email is on the entry's unexpired share list. Public entries are not served on /share/."""
    if not entry or entry.get("public") or not email:
        return False
    try:
        return norm_email(email) in active_shares(entry)
    except ArtifactError:
        return False


def check_name(name):
    if not NAME_RE.match(name or "") or name in RESERVED:
        raise ArtifactError("Invalid name %r: use lowercase a-z, 0-9 and '-', max 63 chars, "
                            "not one of %s" % (name, ", ".join(sorted(RESERVED))))


@contextmanager
def locked():
    ROOT.mkdir(parents=True, exist_ok=True)
    with open(str(LOCK), "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def read():
    try:
        return json.loads(REGISTRY.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def write(reg):
    tmp = REGISTRY.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(str(tmp), str(REGISTRY))


def _trash(name, path):
    TRASH.mkdir(parents=True, exist_ok=True)
    dest = TRASH / ("%s-%s" % (name, time.strftime("%Y%m%d-%H%M%S")))
    shutil.move(str(path), str(dest))
    for extra in sorted(TRASH.glob(name + "-2*"))[:-KEEP_VERSIONS]:
        shutil.rmtree(str(extra), ignore_errors=True)
    return dest


def default_owner():
    """Name of the Hermes profile doing the work ('default' outside a named profile)."""
    home = os.environ.get("HERMES_HOME", "")
    try:  # inside Hermes this follows the active profile even in a multi-profile gateway
        from hermes_constants import get_hermes_home  # public plugin API
        home = str(get_hermes_home())
    except Exception:
        pass
    parts = Path(home).parts if home else ()
    return parts[-1] if len(parts) >= 2 and parts[-2] == "profiles" else "default"


def _entry(prev, kind, title, description, owner, public, **extra):
    entry = {
        "type": kind,
        "title": title or prev.get("title") or "",
        "description": description if description is not None else prev.get("description", ""),
        # None keeps the current visibility; new artifacts are private.
        "public": bool(prev.get("public")) if public is None else bool(public),
        "owner": owner or prev.get("owner") or default_owner(),
        "created": prev.get("created") or now(),
        "updated": now(),
    }
    if prev.get("shared_with"):
        entry["shared_with"] = prev["shared_with"]
    entry.update(extra)
    return entry


def deploy(name, source, title=None, description=None, owner=None, public=None):
    """Create or replace a static artifact from an .html file or a directory."""
    check_name(name)
    src = Path(source).expanduser().resolve()
    if not src.exists():
        raise ArtifactError("Source not found: %s" % src)
    if src.is_dir() and not (src / "index.html").is_file():
        raise ArtifactError("Directory needs an index.html: %s" % src)
    if src.is_file() and src.suffix.lower() not in (".html", ".htm"):
        raise ArtifactError("Single-file deploys must be .html; pass a directory for other assets")
    with locked():
        reg = read()
        prev = reg.get(name, {})
        if prev.get("type") == "proxy":
            raise ArtifactError("%r is a proxy artifact; remove it first to replace it" % name)
        SITES.mkdir(parents=True, exist_ok=True)
        staging = SITES / (".%s.staging" % name)
        shutil.rmtree(str(staging), ignore_errors=True)
        if src.is_dir():
            shutil.copytree(str(src), str(staging), symlinks=False,
                            ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".DS_Store"))
        else:
            staging.mkdir(parents=True)
            shutil.copy2(str(src), str(staging / "index.html"))
        live = SITES / name
        if live.exists():
            _trash(name, live)
        os.replace(str(staging), str(live))
        reg[name] = _entry(prev, "static", title or name, description, owner, public)
        write(reg)
        return url(name, reg[name]["public"])


def register_proxy(name, target, title=None, description=None, owner=None, public=None):
    """Create or update an artifact that forwards /<name>/* to a backend (dynamic apps)."""
    check_name(name)
    if not re.match(r"^https?://[^/\s]+(/\S*)?$", target or ""):
        raise ArtifactError("Target must be an http(s) URL, e.g. http://127.0.0.1:8787")
    with locked():
        reg = read()
        prev = reg.get(name, {})
        if prev.get("type") == "static":
            raise ArtifactError("%r is a static artifact; remove it first to replace it" % name)
        reg[name] = _entry(prev, "proxy", title or name, description, owner, public, target=target.rstrip("/"))
        write(reg)
        return url(name, reg[name]["public"])


def set_visibility(name, public):
    with locked():
        reg = read()
        if name not in reg:
            raise ArtifactError("No artifact named %r" % name)
        reg[name]["public"] = bool(public)
        reg[name]["updated"] = now()
        write(reg)
        return url(name, reg[name]["public"])


def share(name, emails, days=None, invites=None):
    """Allow emails to open /share/<name>/ (optionally for N days).

    Returns (shared_url, {email: invite_url}). Invite links are made when the built-in login is
    enabled (ARTIFACTS_AUTH contains 'password'): each person gets a personal link that signs them
    in to this one artifact. Re-sharing an email replaces its invite link."""
    addrs = sorted({norm_email(e) for e in emails})
    if not addrs:
        raise ArtifactError("Give at least one email")
    if days is not None and not (0 < days <= 3650):
        raise ArtifactError("days must be between 1 and 3650")
    invites = INVITES_ENABLED if invites is None else invites
    expires = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + days * 86400)) if days else None
    links = {}
    with locked():
        reg = read()
        if name not in reg:
            raise ArtifactError("No artifact named %r" % name)
        if reg[name].get("public"):
            raise ArtifactError("%r is public; make it private first (artifacts private %s)" % (name, name))
        shares = dict(reg[name].get("shared_with") or {})
        for e in addrs:
            info = {"added": now(), "expires": expires}
            if invites:
                token = secrets.token_urlsafe(24)
                info["invite"] = token_hash(token)
                links[e] = invite_url(name, token)
            shares[e] = info
        reg[name]["shared_with"] = shares
        write(reg)
        return shared_url(name), links


def find_invite(name, token):
    """Email whose active invite for name matches token, else None."""
    if not token or len(token) > 128:
        return None
    entry = read().get(name)
    if not entry or entry.get("public"):
        return None
    h = token_hash(token)
    for e, info in active_shares(entry).items():
        if info.get("invite") and secrets.compare_digest(info["invite"], h):
            return e
    return None


def invite_id(entry, email):
    """Short id of the email's current invite (changes when re-shared), or None."""
    info = active_shares(entry or {}).get(email) or {}
    return (info.get("invite") or "")[:16] or None


def unshare(name, emails=None):
    """Revoke the given emails, or every share when emails is empty. Returns remaining emails."""
    with locked():
        reg = read()
        if name not in reg:
            raise ArtifactError("No artifact named %r" % name)
        shares = dict(reg[name].get("shared_with") or {})
        if emails:
            for e in {norm_email(x) for x in emails}:
                if shares.pop(e, None) is None:
                    raise ArtifactError("%s is not on the share list of %r" % (e, name))
        else:
            shares = {}
        if shares:
            reg[name]["shared_with"] = shares
        else:
            reg[name].pop("shared_with", None)
        write(reg)
        return sorted(shares)


def remove(name, by=None):
    with locked():
        reg = read()
        if name not in reg:
            raise ArtifactError("No artifact named %r" % name)
        live = SITES / name
        trashed = _trash(name, live) if live.exists() else None
        entry = reg.pop(name)
        if trashed:
            (trashed / ".artifact.json").write_text(
                json.dumps(dict(entry, removed_by=by, removed=now()), ensure_ascii=False), encoding="utf-8")
        write(reg)
    return trashed


def _public_shares(shares):
    """Share info without the invite hashes."""
    return {e: {k: v for k, v in i.items() if k != "invite"} for e, i in shares.items()}


def listing():
    out = []
    for k, v in sorted(read().items()):
        item = dict(v, name=k, url=url(k, v.get("public")))
        shares = {} if v.get("public") else active_shares(v)
        item["shared_with"] = _public_shares(shares)
        if shares:
            item["shared_url"] = shared_url(k)
        out.append(item)
    return out


def info(name):
    reg = read()
    if name not in reg:
        raise ArtifactError("No artifact named %r" % name)
    entry = dict(reg[name], name=name, url=url(name, reg[name].get("public")))
    if entry.get("shared_with"):
        entry["shared_with"] = _public_shares(entry["shared_with"])
    return entry
