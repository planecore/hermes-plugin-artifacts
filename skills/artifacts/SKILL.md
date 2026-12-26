---
name: artifacts
description: Use when publishing a web page, dashboard or web app for the user.
version: 1.0.0
author: hermes-artifacts
license: MIT
platforms: [linux, macos]
metadata:
  hermes:
    tags: [artifacts, html, website, publish, deploy, hosting, share, dashboard]
    related_skills: [frontend-design]
---

# Artifacts

Every web page, report, dashboard or small web app you build for the user is published on their
own artifacts site. Use the `artifacts_publish` / `artifacts_list` / `artifacts_manage` tools, or
the `artifacts` CLI through the terminal (same operations). Never start your own public web
server, open firewall ports, or upload to another host for this.

| Visibility | URL | Who can open it |
|---|---|---|
| private (default) | `ORIGIN/<name>/` | The owner, after signing in |
| shared | `ORIGIN/share/<name>/` | Only the emails on its share list (and the owner) |
| public | `ORIGIN/public/<name>/` | Anyone with the link, no login |

`ORIGIN` is the site's address; the tools and CLI print full URLs, so copy them exactly.

## When to Use

- The user asks to "publish", "deploy", "host", "make a page/dashboard" or "share as a website".
- You built HTML the user should open in a browser or on their phone.
- They want someone else to see a page (share it with that person's email).
- Updating, listing, changing visibility of, sharing or removing a published artifact.
- A bot runs a web app with its own backend that should get a URL.

Don't use for files the user only needs as an attachment.

## Quick Reference

```
artifacts list [--json]
artifacts deploy NAME PATH [--public] --title "T" --description "D"   # PATH = .html or dir with index.html
artifacts proxy  NAME http://127.0.0.1:PORT [--public] --title "T"     # app with its own backend
artifacts public NAME | private NAME
artifacts share NAME EMAIL... [--days N]      # prints /share/NAME/ and, with built-in login, invite links
artifacts unshare NAME [EMAIL...]             # those emails, or everyone
artifacts shares NAME | info NAME | url NAME
artifacts remove NAME                         # moved to trash, last 3 versions kept
artifacts status                              # server settings and health
```

## Procedure

1. **Name.** Lowercase `a-z`, `0-9`, `-`, max 63 chars, ASCII only (non-Latin titles go in the
   title). List first: reusing a name REPLACES that artifact (visibility and shares are kept).
   Only replace an artifact you own or the user asked you to change.
2. **Build for a sub-path.** The site is served under `/<name>/`, `/share/<name>/` or
   `/public/<name>/`, so every link, `src`, `href`, `fetch()`, CSS `url()`, manifest and
   service-worker path must be RELATIVE (`app.js`, `api/data`, `./`), never root-absolute
   (`/app.js`). Single `.html` files with inline CSS/JS need nothing special. Check: searching the
   files for `="/`, `url(/` and `'/api` finds nothing. Root-absolute paths are the #1 cause of a
   blank page.
3. **Choose visibility.** Private unless the user EXPLICITLY asked for public ("make it public",
   "anyone should be able to open it"). When they name who should see it, use share, not public.
   Never make something public to save a login, and never publish personal, financial, health,
   location, contact or credential data publicly even if asked: warn them instead. If unsure,
   publish private and ask.
4. **Publish.** Keep the source in a durable directory (not a scratch/temp dir that gets
   pruned), then publish it. For a dynamic app, keep its own service running on 127.0.0.1 and
   publish it as a proxy; the backend sees paths without the artifact prefix
   (`X-Forwarded-Prefix` carries it).
5. **Verify** from the server (requests from this host skip the login unless the owner turned
   that off):
   `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:PORT/NAME/` returns 200, and so do the
   assets index.html references. For a page rendered by JavaScript a 200 proves nothing about
   the content: open it in a browser tool and look at it, at phone width (390px) and desktop
   width, before reporting. If no browser is available, at least syntax-check the script
   (`node --check`) and say that no visual check was done.
6. **Report** the exact URL the tool printed and whether it is private, shared or public.

## Sharing with specific people

- `share` only works on private artifacts. Prefer `--days` for one-off shares.
- How the guest signs in depends on the server: a Cloudflare one-time code sent to their email,
  their tailnet login, or a personal invite link (built-in login). With invite links, give the
  user each person's link to send; a link works only for that person and that artifact, and
  sharing the same email again replaces it.
- Proxy apps on `/share/` receive the guest's email in the `X-Artifacts-Viewer` header.

## Apps that store data

Static artifacts can't save anything server-side. For "sync between devices" or "shared between
two people": write a small backend (e.g. stdlib Python serving index.html plus `GET/POST api/...`,
atomic JSON writes to a `data/` dir) bound to 127.0.0.1 on a free port (check `ss -ltn`), run it
as a service (systemd user unit, launchd, etc.), then `artifacts proxy NAME http://127.0.0.1:PORT`.
- The proxy forwards GET, HEAD and POST only: use POST for writes, not PUT/DELETE.
- A static artifact can't become a proxy in place: remove it first.
- Multi-user state: POST per-key patches that the server merges under a lock, not whole-object
  replaces, or two people's changes overwrite each other. Validate types and sizes server-side.
- Proxy apps return 502 when their backend is down; check that service first.

## Pitfalls

- Never put secrets, API keys or tokens in any artifact, private ones included.
- Public artifacts answer only under `/public/<name>/`; the private URL redirects there.
- Elements toggled with the `hidden` attribute still show if a CSS rule sets their `display`;
  add `[hidden]{display:none}` for such classes.
- Never edit `registry.json` or `sites/` by hand; always use the tools or the CLI.
- Editing a deployed static artifact whose source is gone: start from the live copy
  (`curl -s http://127.0.0.1:PORT/NAME/ > index.html`).
- Mixed right-to-left and left-to-right text (Hebrew, Arabic): set `dir="auto"` on user content,
  wrap Latin/number runs inside RTL sentences in `<bdi>`.

## Verification

`artifacts info NAME` shows the entry, its visibility and URL, and the curl in step 5 returns 200.
