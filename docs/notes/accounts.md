# Accounts and the login in front of everything

Since 2026-12-31 every page, API, WebSocket and file needs a signed-in account
(`Services/AccessGate.cs`, `Accounts.cs`, `Sessions.cs`, `AccountPages.cs`). There is no off switch.

**Why it is not optional.** The gate used to match one hostname (`SWIM_GATE_HOST`) and to be skipped
in the local edition, which "binds to localhost only". A public deployment turned out to be a local
edition with a tunnel in front of it, so the whole site was open, including `/setup`: anyone could
read the SWIM user and queue names and overwrite the feed credentials. A tunnel dials from
127.0.0.1, so binding to localhost protects nothing.

## The first admin

While there are no accounts the site is locked. Either:
- open it **on the server itself** at `http://localhost:5001` (an `ssh -L 5001:localhost:5001`
  tunnel also counts) and fill in the form, or
- set `SWIM_ADMIN_USER` and `SWIM_ADMIN_PASS` and restart. `SWIM_GATE_USER` / `_PASS` from an older
  `.env` work too. They are read only while no account exists. A password under 12 characters has
  to be replaced at the first sign-in.

Lost the only admin password: stop the server, delete `accounts/accounts.json`, start again. That
removes every account. A file that exists but cannot be read keeps the site locked and does **not**
reopen first-run setup.

## Roles

| role | may |
|---|---|
| member | use every tool |
| admin | also manage people (`/account`), `/setup`, the SYSTEM group; sees un-masked LADD identities when `LADD_BYPASS_KEY` is set |

Admins add people at `/account`. The page shows a temporary password once; it must be changed at the
first sign-in, and nothing else opens until then.

## The look

The login screen is the home desktop's greeter, drawn at whatever address was asked for. It and
`/account` are styled by `wwwroot/gate/` with `shared/gtk.js` and `gtk-theme.css`, so they follow
System > Dark Theme, and phones get the card page's dark style. Those four files are public; a page
drawn before sign-in cannot load anything else.

## Rules a change must keep

- **Deny by default.** Only `IsPublic` answers without a login. `Install` is called before the
  static files and routes, so a new route is private with no work.
- **`IsDirectLocal`** needs a loopback address, no proxy header and a localhost `Host`. It guards
  first-run setup and the few GETs in `LocalPaths` (the STARS service's enrichment, the curl health
  checks). A reverse proxy that adds no forwarding header and rewrites `Host` would defeat it;
  Cloudflare always adds its own.
- **Revoking a session aborts its open requests.** A scope is one socket, authorized once when it
  opened. Disable, delete, reset and role changes all revoke.
- **Gated responses are `private`.** Cloudflare caches by file extension and would serve its copy to
  anyone. After first turning the login on, purge the Cloudflare cache once.
- Passwords are PBKDF2-SHA256, 600,000 rounds. Sessions are random tokens stored hashed, 30 days.
  Guessing is limited to 10 tries per address per 15 minutes, never per account, or a stranger could
  lock the owner out.
- `accounts/` is per deployment, git-ignored, and excluded from builds.

## Not covered

- The STARS service run on its own (`swimreader-stdds` on the Pi) still listens on `0.0.0.0:5000`
  with no login. The copy the local edition starts is bound to 127.0.0.1,
  on a free port if another program holds 5000,
  and `StarsProcess` restarts it if it exits and shows the reason in the Server Monitor.
- Desktop DGScope clients and scripts that used the site through its public address cannot sign in:
  Basic Auth is no longer accepted.
