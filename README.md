# hermes-artifacts

Let your [Hermes Agent](https://github.com/NousResearch/hermes-agent) bots publish web pages,
dashboards and small web apps on a site **you** host. Everything is private by default. You
get an owner dashboard where you can make an artifact public or private, share it with specific
people (with an optional expiry), or remove it.

- **Pages and apps.** Publish an `.html` file or a folder (static), or put a URL on an app that
  runs its own backend (proxy).
- **Three visibilities.** Private (`/<name>/`), shared with chosen emails (`/share/<name>/`) and
  public (`/public/<name>/`).
- **Three ways to sign in, which you can combine:** Cloudflare Access, Tailscale
  (`tailscale serve`), and a built-in password login with personal invite links.
- **Small and dependency-free.** The server is stdlib-only Python (3.8+), about 1,500 lines. It
  runs as its own service, so a crash there never touches the Hermes gateway.
- **Bots on the same machine skip the login** when they check their own work (you can turn
  this off).

The plugin gives Hermes:

| | |
|---|---|
| Tools (toolset `artifacts`) | `artifacts_publish`, `artifacts_list`, `artifacts_manage` |
| Skill | `artifacts:artifacts`: how to build for a sub-path, visibility rules, verification |
| CLI | `hermes artifacts …`, plus a standalone `artifacts` script for bots that use the terminal |

## Install

```bash
hermes plugins install planecore/hermes-plugin-artifacts
hermes plugins enable artifacts        # per profile: hermes -p NAME plugins enable artifacts
```

Optional: put the standalone CLI on your PATH so every bot (and you) can call `artifacts`:

```bash
ln -s ~/.hermes/plugins/artifacts/artifacts_cli.py ~/.local/bin/artifacts
```

## Set up the server

1. **Configure.** Copy `config.example.env` to `~/artifacts/config.env` (or set `ARTIFACTS_ROOT`
   to use another directory) and fill it in. At minimum, set `ARTIFACTS_PUBLIC_ORIGIN` and
   `ARTIFACTS_AUTH`.
2. **Run it as a service** (Linux, systemd user unit):
   ```bash
   artifacts install-service
   systemctl --user daemon-reload && systemctl --user enable --now artifacts
   loginctl enable-linger $USER     # keep it running when you're logged out
   ```
   On other systems, run `python3 artifacts_server.py` under any process manager.
3. **Check it:** `artifacts status` lists the settings, flags any problems, and tells you whether
   the server answers.

The server listens on `127.0.0.1:8790` by default. Put one of the setups below in front of it.
Don't expose the port directly.

### Option A: built-in login (simplest)

```ini
ARTIFACTS_PUBLIC_ORIGIN=https://artifacts.example.com
ARTIFACTS_AUTH=password
```

Run `artifacts set-password`. Only a salted PBKDF2 hash is stored, in `~/artifacts/auth.json`
(mode 0600). Then put any HTTPS reverse proxy in front: Caddy, nginx, Nginx Proxy Manager, or a
Cloudflare Tunnel without Access. You sign in at `/_login`. When you share an artifact, each
person gets a personal invite link. The link opens only that artifact, stops working when you
unshare them, and is replaced if you share with the same email again. Failed logins are
rate-limited.

### Option B: Cloudflare Access

Create two Access applications on the artifacts hostname:

| App | Path | Policy | Setting |
|---|---|---|---|
| Owner | whole host | you | `ARTIFACTS_ACCESS_AUD` = its AUD tag |
| Guest (optional, for sharing) | `/share/*` | One-time PIN, Everyone | `ARTIFACTS_GUEST_AUD` = its AUD tag |

Also add a **Bypass** policy for `/public/*` so public pages open without a login.

```ini
ARTIFACTS_AUTH=cloudflare
ARTIFACTS_ACCESS_TEAM=https://YOUR-TEAM.cloudflareaccess.com
ARTIFACTS_ACCESS_AUD=...
ARTIFACTS_GUEST_AUD=...
ARTIFACTS_OWNER_EMAILS=you@example.com
```

The server checks every Access JWT itself: RS256 against your team's keys, plus the issuer,
expiry and audience. A token from the guest app is never accepted on owner routes. To find an
app's AUD tag, look for the `kid=` value in its login redirect: `curl -sI https://artifacts.example.com/`.

### Option C: Tailscale

```bash
tailscale serve --bg --https=443 http://127.0.0.1:8790
```

```ini
ARTIFACTS_AUTH=tailscale
ARTIFACTS_PUBLIC_ORIGIN=https://HOST.YOUR-TAILNET.ts.net
ARTIFACTS_TAILSCALE_OWNERS=you@example.com     # or * for any signed-in tailnet user
```

`tailscaled` adds `Tailscale-User-Login` for signed-in users and strips any copy the client
sent. The server trusts that header only when Tailscale auth is on and the connection comes
from the same machine. **If you run another reverse proxy on the same host, make sure it strips
`Tailscale-User-Login` from incoming requests.** Signed-in tailnet users who aren't owners can
open `/share/` pages that were shared with their login email.

You can combine methods, for example `ARTIFACTS_AUTH=cloudflare,tailscale`: the public hostname
goes through Cloudflare and the tailnet name through Tailscale. If you do, add the second origin
to `ARTIFACTS_EXTRA_ORIGINS` so the dashboard's buttons work from both.

## Use

Ask any bot to "publish this as a page" or "make me a dashboard for …". The bundled skill tells
it how. From the shell:

```bash
artifacts deploy report ./site --title "Q3 report"      # private
artifacts share report friend@example.com --days 7
artifacts proxy tracker http://127.0.0.1:8801 --title "Tracker"
artifacts list
```

## Data layout

```
~/artifacts/
  config.env      settings (yours)
  auth.json       password hash + cookie key (built-in login only, 0600)
  registry.json   the artifacts (managed by the CLI and tools; don't edit by hand)
  sites/<name>/   static files
  trash/          removed or replaced versions (last 3 per name)
```

## Security model

- **Bots on the same machine.** A request from this machine without `X-Forwarded-For` is
  treated as the owner, so your bots can check their own pages. That means your reverse proxy
  **must** add `X-Forwarded-For`. Caddy, Nginx Proxy Manager, cloudflared and
  `tailscale serve` do this out of the box. Plain nginx only does it when configured:
  ```nginx
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  ```
  Unsure? Set `ARTIFACTS_TRUST_HOST=0` and bots will need to sign in like everyone else.
- **Host check.** The server only answers to host names from `ARTIFACTS_PUBLIC_ORIGIN`,
  `ARTIFACTS_EXTRA_ORIGINS`, its bind addresses and localhost, which stops DNS-rebinding
  attacks. Add other names (a LAN IP, say) with `ARTIFACTS_ALLOWED_HOSTS`.
- **Request framing.** The server reads every request body in full before it answers.
  Chunked bodies are decoded strictly. Requests with both `Transfer-Encoding` and
  `Content-Length`, a malformed or repeated length, a repeated `Host`, or whitespace in a header
  name are refused, so nothing can hide a second request inside a body. Every
  `X-Forwarded-For` line counts, not only the first.
- **Public routes.** They only ever serve artifacts marked public. Any path containing `.` or
  `..` segments, a backslash or a NUL is refused before routing, so a CDN bypass rule on
  `/public/*` can't be stretched to reach private content.
- **Shared pages.** Asking for a page you weren't shared on gets the same answer as asking
  for one that doesn't exist, so nobody can guess names. Shared pages can't be framed, and
  their files are marked `private` (HTML is never cached).
- **Proxied apps.** Your backend's own `Cache-Control` passes through unchanged, so set it
  yourself if a CDN sits in front.
- **Invite links.** Each link is a password for one artifact. Whoever holds it can open that
  page until you unshare or re-share that person.
- **Dashboard changes and sessions.** Dashboard changes need a same-origin `Origin` header,
  and cross-site requests are refused even from this machine. Session cookies are `HttpOnly`
  and `SameSite=Lax`, plus `Secure` on HTTPS. Signing out clears the cookie in that browser.
  Changing the password signs everyone out.
- **Tokens passed to your apps.** Proxy backends never get a guest's or visitor's login token
  on `/share/` or `/public/`. Shared routes send `X-Artifacts-Viewer: <email>` instead. On
  private routes your Cloudflare token is passed through, so your own apps can check who you
  are.
- **Your bots' pages share the dashboard's origin.** All artifacts and the dashboard live on
  one origin, so a page you publish can call the dashboard API while you have it open. Only
  publish code from bots you trust.
- **Failed logins are rate-limited per client.** Parallel attempts count against the limit
  too. The client address comes from the last `X-Forwarded-For` entry, so never expose the
  port directly.
- **Tailscale logins.** These are only trusted from tailnet client addresses (100.64.0.0/10,
  fd7a:115c:a1e0::/48). Logins that aren't email addresses, such as `user@github`, can be
  owners but can't be shared with.

## Tests

```bash
python3 tests/test_e2e.py     # throwaway servers, a fake Cloudflare team; needs `cryptography`
```

## License

MIT
