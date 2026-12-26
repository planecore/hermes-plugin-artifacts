"""hermes-artifacts: let Hermes bots publish web pages and apps on your own server.

The plugin gives Hermes:
  - tools  artifacts_publish, artifacts_list, artifacts_manage   (toolset "artifacts")
  - skill  artifacts:artifacts   (how to build and publish pages for a sub-path, visibility rules)
  - CLI    hermes artifacts ...  (the same commands as the standalone `artifacts` script)

The web server itself (artifacts_server.py) runs as its own service, never inside the gateway:
`hermes artifacts install-service`, or any process manager running `python3 artifacts_server.py`.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)
HERE = Path(__file__).resolve().parent
TOOLSET = "artifacts"

PUBLISH_SCHEMA = {
    "name": "artifacts_publish",
    "description": (
        "Publish a web page or web app on the user's artifacts site and get its URL. Give `path` for a "
        "static site (an .html file, or a directory containing index.html) or `backend_url` for an app "
        "that runs its own HTTP server (e.g. http://127.0.0.1:8787). Reusing a name REPLACES that "
        "artifact, so list first. Every link, src, fetch() and CSS url() must be RELATIVE (the site is "
        "served under /<name>/). Artifacts are private unless the user explicitly asked for public; "
        "never publish personal, financial, health, location or credential data publicly. Load the "
        "artifacts:artifacts skill before building a page."),
    "parameters": {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "URL name: lowercase a-z, 0-9, '-', max 63 chars"},
            "path": {"type": "string", "description": "Static site: .html file or directory with index.html"},
            "backend_url": {"type": "string", "description": "Dynamic app: http(s) URL of its running backend"},
            "title": {"type": "string", "description": "Title shown on the dashboard (any language)"},
            "description": {"type": "string", "description": "One-line description"},
            "visibility": {"type": "string", "enum": ["private", "public", "keep"],
                           "description": "private (default for new), public (only if the user asked), "
                                          "keep (leave an existing artifact's visibility as is)"},
        },
        "required": ["name"],
    },
}

LIST_SCHEMA = {
    "name": "artifacts_list",
    "description": "List the artifacts on the user's artifacts site: name, type, visibility, owner, "
                   "updated time, URL and who each is shared with.",
    "parameters": {"type": "object", "properties": {}},
}

MANAGE_SCHEMA = {
    "name": "artifacts_manage",
    "description": (
        "Change one artifact: info, make it public or private, share it with specific emails "
        "(optionally for N days; returns the /share/ URL and, with the built-in login, one personal "
        "invite link per email to send them), unshare (some emails, or everyone when none given), or "
        "remove it (moved to trash, restorable). Only make an artifact public when the user explicitly "
        "asked; prefer share when they named who should see it."),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["info", "public", "private", "share", "unshare", "remove"]},
            "name": {"type": "string"},
            "emails": {"type": "array", "items": {"type": "string"}, "description": "share/unshare"},
            "days": {"type": "integer", "description": "share: access expires after this many days"},
        },
        "required": ["action", "name"],
    },
}


def _lib():
    from . import artifacts_lib
    return artifacts_lib


def _ok(**data):
    return json.dumps(dict(data, ok=True), ensure_ascii=False)


def _err(exc):
    return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)


def handle_publish(args, **_):
    lib = _lib()
    try:
        name = args.get("name", "")
        vis = args.get("visibility") or "private"
        public = None if vis == "keep" else vis == "public"
        if bool(args.get("path")) == bool(args.get("backend_url")):
            raise lib.ArtifactError("Give exactly one of path (static site) or backend_url (running app)")
        if args.get("path"):
            url = lib.deploy(name, args["path"], args.get("title"), args.get("description"), public=public)
        else:
            url = lib.register_proxy(name, args["backend_url"], args.get("title"), args.get("description"),
                                     public=public)
        entry = lib.info(name)
        return _ok(url=url, public=bool(entry.get("public")), type=entry["type"])
    except Exception as exc:  # noqa: BLE001 -- tools return errors, never raise
        return _err(exc)


def handle_list(args, **_):
    lib = _lib()
    try:
        items = lib.listing()
        for i in items:
            i.pop("target", None)
        return _ok(artifacts=items)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


def handle_manage(args, **_):
    lib = _lib()
    try:
        action, name = args.get("action"), args.get("name", "")
        if action == "info":
            entry = lib.info(name)
            entry.pop("target", None)
            return _ok(artifact=entry)
        if action in ("public", "private"):
            return _ok(url=lib.set_visibility(name, action == "public"), public=action == "public")
        if action == "share":
            shared, invites = lib.share(name, args.get("emails") or [], args.get("days"))
            return _ok(shared_url=shared, invites=invites)
        if action == "unshare":
            return _ok(still_shared_with=lib.unshare(name, args.get("emails") or None))
        if action == "remove":
            trashed = lib.remove(name, by=lib.default_owner())
            return _ok(removed=name, restorable_from=str(trashed) if trashed else None)
        raise lib.ArtifactError("Unknown action %r" % action)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


def _setup_cli(parser):
    from .artifacts_cli import build_parser
    build_parser(parser)


def _handle_cli(args):
    from .artifacts_cli import run
    return run(args)


def register(ctx) -> None:
    """Plugin entry point, called by the Hermes plugin loader."""
    for schema, handler, emoji in ((PUBLISH_SCHEMA, handle_publish, "🌐"),
                                   (LIST_SCHEMA, handle_list, "🗂️"),
                                   (MANAGE_SCHEMA, handle_manage, "🔗")):
        ctx.register_tool(name=schema["name"], toolset=TOOLSET, schema=schema, handler=handler, emoji=emoji)
    skills = HERE / "skills"
    for child in sorted(skills.iterdir()) if skills.is_dir() else ():
        if (child / "SKILL.md").is_file():
            ctx.register_skill(child.name, child / "SKILL.md")
    ctx.register_cli_command(
        name="artifacts", help="Publish and manage web artifacts",
        description="hermes-artifacts: publish pages and apps on your own artifacts server.",
        setup_fn=_setup_cli, handler_fn=_handle_cli)


__all__ = ["register"]
