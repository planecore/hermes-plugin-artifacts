#!/usr/bin/env python3
"""artifacts: publish web pages and apps on your own artifacts server.

  artifacts list [--json]
  artifacts deploy NAME PATH [--public|--private] [--title T] [--description D]
                                         # PATH = .html file or a dir with index.html
  artifacts proxy  NAME URL  [--public|--private] [--title T] [--description D]
                                         # dynamic app with its own backend
  artifacts public  NAME                 # visible to anyone with the link
  artifacts private NAME                 # back behind the owner login
  artifacts share   NAME EMAIL... [--days N]   # let these people open /share/NAME/
  artifacts unshare NAME [EMAIL...]      # revoke those emails, or everyone when none given
  artifacts shares  NAME                 # who it is shared with
  artifacts info    NAME | url NAME
  artifacts remove  NAME                 # moves to <root>/trash (restorable)

Server:
  artifacts status                       # settings, problems and whether the server answers
  artifacts serve                        # run the server in the foreground
  artifacts set-password                 # built-in login: set the owner password
  artifacts install-service [--force]    # write a systemd user unit for the server (Linux)
"""
import argparse
import getpass
import json
import os
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
try:
    from . import artifacts_lib as lib
except ImportError:  # run as a script (or via the ~/.local/bin symlink)
    sys.path.insert(0, str(HERE))
    import artifacts_lib as lib


def build_parser(p):
    """Add the artifacts subcommands to parser p (used by `artifacts` and `hermes artifacts`)."""
    sub = p.add_subparsers(dest="artifacts_cmd")
    ls = sub.add_parser("list", help="List artifacts")
    ls.add_argument("--json", action="store_true")
    for cmd, arg, hlp in (("deploy", "path", "Publish an .html file or a directory with index.html"),
                          ("proxy", "target", "Publish a running backend (http://HOST:PORT)")):
        s = sub.add_parser(cmd, help=hlp)
        s.add_argument("name")
        s.add_argument(arg)
        s.add_argument("--title")
        s.add_argument("--description")
        vis = s.add_mutually_exclusive_group()
        vis.add_argument("--public", dest="public", action="store_const", const=True, default=None)
        vis.add_argument("--private", dest="public", action="store_const", const=False)
    for cmd, hlp in (("info", "Show one artifact"), ("remove", "Remove (moves to trash)"),
                     ("url", "Print the URL"), ("public", "Make public"), ("private", "Make private"),
                     ("shares", "Who it is shared with")):
        sub.add_parser(cmd, help=hlp).add_argument("name")
    sh = sub.add_parser("share", help="Let these emails open /share/NAME/")
    sh.add_argument("name")
    sh.add_argument("emails", nargs="+")
    sh.add_argument("--days", type=int)
    us = sub.add_parser("unshare", help="Revoke emails (or everyone)")
    us.add_argument("name")
    us.add_argument("emails", nargs="*")
    sub.add_parser("status", help="Show settings and check the server")
    sub.add_parser("serve", help="Run the server in the foreground")
    sub.add_parser("set-password", help="Set the owner password for the built-in login")
    svc = sub.add_parser("install-service", help="Write a systemd user unit for the server")
    svc.add_argument("--force", action="store_true", help="Overwrite an existing unit")
    return p


def _print_list(items):
    if not items:
        print("No artifacts.")
    for i in items:
        vis = "public" if i.get("public") else ("shared" if i.get("shared_with") else "private")
        print("%-22s %-6s %-7s %-9s %s  %s" % (i["name"], i["type"], vis, i["owner"], i["updated"], i["url"]))
        if i.get("shared_with"):
            print("%22s shared %s with %s" % ("", i["shared_url"], ", ".join(sorted(i["shared_with"]))))


def cmd_status():
    from artifacts_server import problems, SHARING_ENABLED  # noqa: E402 (reads the same config)
    import artifacts_auth as auth
    print("hermes-artifacts %s" % lib.VERSION)
    print("root:      %s%s" % (lib.ROOT, "" if lib.CONFIG_FILE.exists() else "  (no config.env yet)"))
    print("origin:    %s" % lib.PUBLIC_ORIGIN)
    print("listen:    %s port %s" % (lib.cfg("ARTIFACTS_BIND", "127.0.0.1"), lib.cfg("ARTIFACTS_PORT", "8790")))
    print("auth:      %s" % (", ".join(sorted(lib.AUTH_METHODS)) or "host only"))
    if "password" in lib.AUTH_METHODS:
        print("password:  %s" % ("set" if auth.password_configured() else "NOT SET (run: artifacts set-password)"))
    print("sharing:   %s" % ("on" if SHARING_ENABLED else "off"))
    print("artifacts: %d" % len(lib.read()))
    issues = problems()
    for p in issues:
        print("problem:   %s" % p)
    port = lib.cfg("ARTIFACTS_PORT", "8790")
    host = (lib.cfg_list("ARTIFACTS_BIND", "127.0.0.1") or ["127.0.0.1"])[-1]
    host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    try:
        with urllib.request.urlopen("http://%s:%s/_health" % (host, port), timeout=3) as r:
            print("server:    answering on %s:%s (%s)" % (host, port, r.status))
    except Exception as exc:
        print("server:    NOT answering on %s:%s (%s)" % (host, port, exc.__class__.__name__))
        return 1
    return 1 if issues else 0


def cmd_set_password():
    import artifacts_auth as auth
    if not sys.stdin.isatty():
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("New owner password: ")
        if getpass.getpass("Again: ") != pw:
            raise lib.ArtifactError("Passwords don't match")
    auth.set_password(pw)
    print("Password saved (hash only) in %s. Everyone signed in before has to sign in again." % auth.AUTH_FILE)
    if "password" not in lib.AUTH_METHODS:
        print("Note: add 'password' to ARTIFACTS_AUTH in %s and restart the server to use it." % lib.CONFIG_FILE)


UNIT = """[Unit]
Description=hermes-artifacts server (pages and apps published by Hermes bots)
After=network-online.target
Wants=network-online.target

[Service]
Environment=PYTHONUNBUFFERED=1
Environment=ARTIFACTS_ROOT={root}
ExecStart={python} {server}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""


def cmd_install_service(force=False):
    unit = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user/artifacts.service"
    if unit.exists() and not force:
        raise lib.ArtifactError("%s exists; use --force to overwrite it" % unit)
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(UNIT.format(root=lib.ROOT, python=sys.executable, server=HERE / "artifacts_server.py"))
    print("Wrote %s\nStart it with:\n  systemctl --user daemon-reload\n  systemctl --user enable --now artifacts\n"
          "  loginctl enable-linger $USER   # keep it running after you log out" % unit)


def run(a):
    """Run parsed arguments. Returns the exit status."""
    cmd = getattr(a, "artifacts_cmd", None)
    if str(HERE) not in sys.path:  # server/auth modules are imported by plain name
        sys.path.insert(0, str(HERE))
    try:
        if cmd is None:
            print(__doc__.strip())
            return 0
        if cmd == "list":
            items = lib.listing()
            if a.json:
                print(json.dumps(items, ensure_ascii=False, indent=1))
            else:
                _print_list(items)
        elif cmd == "deploy":
            print(lib.deploy(a.name, a.path, a.title, a.description, public=a.public))
        elif cmd == "proxy":
            print(lib.register_proxy(a.name, a.target, a.title, a.description, public=a.public))
        elif cmd in ("public", "private"):
            print(lib.set_visibility(a.name, cmd == "public"))
        elif cmd == "info":
            print(json.dumps(lib.info(a.name), ensure_ascii=False, indent=1))
        elif cmd == "share":
            shared, invites = lib.share(a.name, a.emails, a.days)
            print(shared)
            for e, link in sorted(invites.items()):
                print("invite for %s: %s" % (e, link))
        elif cmd == "unshare":
            left = lib.unshare(a.name, a.emails)
            print("still shared with: %s" % (", ".join(left) if left else "nobody"))
        elif cmd == "shares":
            shares = lib.active_shares(lib.info(a.name))
            if not shares:
                print("not shared")
            for e, i in sorted(shares.items()):
                print("%-40s added %s  expires %s" % (e, i.get("added"), i.get("expires") or "never"))
        elif cmd == "remove":
            t = lib.remove(a.name)
            print("removed %s%s" % (a.name, (" (restorable from %s)" % t) if t else ""))
        elif cmd == "url":
            lib.info(a.name)
            print(lib.url(a.name))
        elif cmd == "status":
            return cmd_status()
        elif cmd == "serve":
            import artifacts_server
            artifacts_server.main()
        elif cmd == "set-password":
            cmd_set_password()
        elif cmd == "install-service":
            cmd_install_service(a.force)
    except lib.ArtifactError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    p = argparse.ArgumentParser(prog="artifacts", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    build_parser(p)
    return run(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
