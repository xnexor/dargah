# Dargah (درگاه)

[English](README.md) · [فارسی](README.fa.md)

[![Release](https://img.shields.io/github/v/release/xnexor/dargah)](https://github.com/xnexor/dargah/releases)
[![Downloads](https://img.shields.io/github/downloads/xnexor/dargah/total)](https://github.com/xnexor/dargah/releases)

An nginx front panel: put nginx in front of your proxy cores, route TLS
by SNI without decrypting it (REALITY fronting), terminate and proxy
HTTP services, and let everything unrecognised fall through to a decoy
site — all from one config file shared by a CLI and a web panel.

Dargah is an original codebase written in Go, using only the standard
library. It compiles to a single static binary and is designed for
small VPS hosts.

> Status: **v0.5.2 — panel, installer, certificate management and the
> one-line setup flow complete.** Everything is implemented and tested
> locally, including against a real nginx and a local ACME test server
> (Pebble) in isolated prefixes.

## Screenshots

<details>
<summary>Click to expand</summary>

![Dargah panel dashboard with example data](docs/assets/dashboard-en.png)

![Dargah panel sign-in](docs/assets/login-en.png)

</details>

## Quick start

Before you run the installer:

- Ubuntu or Debian (amd64 or arm64), with root/sudo access;
- two domains — one for the decoy site, one for the panel — pointing
  straight at the server (DNS-only, proxy off);
- port 443 free.

Install the latest release with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/xnexor/dargah/main/install.sh | sudo sh
```

Or pin a specific release:

```sh
curl -fsSL https://raw.githubusercontent.com/xnexor/dargah/main/install.sh | sudo env DARGAH_VERSION=v0.5.2 sh
```

Setup asks for the domains, ports, panel password and certificate
method, then prints the panel login link when it finishes, for example
`https://panel.example.com/dargah`. Open that link and sign in with the
password you chose during setup.

Useful commands after installation:

```sh
sudo dargah cert status --config /etc/dargah/dargah.json
sudo dargah set-password --config /etc/dargah/dargah.json
sudo systemctl status dargah-panel nginx
sudo dargah uninstall
```

Full installation details, DNS, certificates, updating, uninstalling
and troubleshooting are further down this page.

## Why a front?

Today your core (e.g. Xray) usually sits directly on 443/8443/2053.
With a front, nginx takes the public ports and the core moves to
loopback ports that are invisible from the internet:

- clients keep dialling the same domains and ports — **their configs do
  not change**;
- nginx reads only the SNI and splices REALITY traffic to the core
  untouched;
- HTTP service domains are spliced to a loopback gateway port where
  nginx terminates TLS and reverse-proxies them;
- anything else lands on a real-looking website instead of the core.

## Safety rules (baked in, not bolted on)

1. Nothing is ever applied without a backup of the previous state.
2. Generated config is validated (`nginx -t`) before it goes live.
3. nginx is reloaded, never restarted, while it is running.
4. Any failure rolls back automatically.
5. The panel binds to loopback by default; it is reached through nginx
   over TLS, never exposed raw.
6. Every value that reaches a generated config is validated first, so
   panel input cannot inject nginx directives.
7. Without a panel password the dashboard stays locked.

## The panel

A bilingual dashboard (English by default, Persian one click away —
the choice is kept in a cookie, with full RTL/LTR support) in the
spirit of the panels operators already know:

- password login (PBKDF2-HMAC-SHA256 hash, HMAC-signed sessions, CSRF
  tokens, lockout after repeated failures);
- services and SNI routes at a glance, with an on-demand reachability
  check for backends;
- add/delete SNI routes (name, SNI or wildcard, backend, public ports,
  enabled/disabled) and HTTP services with buttons;
- "save & apply" runs the transactional sequence:
  backup → write → `nginx -t` → reload → automatic rollback on failure;
- a pending-changes indicator when the config differs from the
  on-disk nginx files.

## Prerequisites

- A small VPS running **Ubuntu or Debian** (phase 1), amd64 or arm64,
  with root access.
- Two domain names you control (for example `www.example.com` for the
  fake site and `panel.example.com` for the panel). They must differ.
- Ports 443 (front) free on the server; the gateway (10445), fake-site
  (10444) and panel (18080) ports are loopback-only.
- For DNS-01 certificates: a Cloudflare API token limited to
  *Zone → DNS → Edit* on your zone only. For HTTP-01: port 80 must be
  able to serve the challenge (setup starts a temporary server when
  port 80 is free).

### DNS

Point both domains straight at the server **before** installing, with
the proxy **off** (Cloudflare: "DNS only", grey cloud):

| Type | Name    | Value         | Proxy    |
|------|---------|---------------|----------|
| A    | `www`   | your server IP | DNS only |
| A    | `panel` | your server IP | DNS only |

Wait until both names resolve to the server, then run the installer.

## Installation details

`install.sh` is only a bootstrap: it downloads the release binary for
your architecture, verifies its SHA-256 against the release
`checksums.txt`, installs it to `/usr/local/bin/dargah` and starts
the interactive `dargah setup` flow, which asks for:

- the fake-site domain and the panel domain (default
  `panel.<fake domain>`; the two must differ);
- ports (defaults: 443 front, 10445 gateway, 10444 fake site,
  18080 panel — the last three loopback only);
- the panel password, hidden, twice, at least 8 characters;
- the certificate method: DNS-01 via Cloudflare (token read hidden,
  stored in a `0600` file) or HTTP-01 via a webroot served on port 80.

After a summary you confirm, setup installs nginx and the stream
module with apt, installs Dargah, writes the config, issues
**production** certificates for both domains, applies the nginx
config transactionally, health-checks both domains through the front
port and prints the panel link (never the password).

Re-running the same command upgrades/repairs in place: config, panel
password, certificates, SNI routes and HTTP services are preserved,
healthy certificates are not reissued, and a mid-flow failure names
the exact step so a re-run continues from there.

Non-interactive use (secrets only via environment, never argv):

```sh
export DARGAH_PANEL_PASSWORD='...' CLOUDFLARE_API_TOKEN='...'
curl -fsSL https://raw.githubusercontent.com/xnexor/dargah/main/install.sh \
  | sudo -E sh -s -- --non-interactive --yes --fake-domain www.example.com
```

To pin a release, pass `DARGAH_VERSION` through `sudo env` as shown in
[Quick start](#quick-start). Phase 1 supports Ubuntu and Debian only.

When setup finishes it prints the panel link, for example
`https://panel.example.com/dargah`. Open it and sign in with the
password you chose during setup. The panel opens in English; use the
**فارسی / English** buttons at the top to switch — the choice is
remembered in a cookie.

### Changing the panel password

```sh
sudo dargah set-password --config /etc/dargah/dargah.json
```

The new password is read hidden from the terminal (or from
`DARGAH_PANEL_PASSWORD`), stored only as a hash, and existing
sessions are invalidated.

### Using the panel

- **Services / SNI destinations**: everything at a glance, with an
  on-demand reachability check.
- **SNI routes**: add a route (name, SNI such as
  `certification.example.com`, backend host/port — typically
  `127.0.0.1` and your core's port) or delete one. Nothing goes live
  until you press **Save & apply**.
- **HTTP services**: domain + path → backend URL, terminated and
  proxied through the loopback gateway.
- **Certificates**: state, expiry and days left per domain, with
  issue/renew buttons. A daily timer renews near expiry.
- **Save & apply** always backs up, runs `nginx -t`, reloads, and
  rolls back automatically on failure. The dashboard shows a
  pending-changes indicator when the config differs from live nginx.

### Updating

Re-run the one-line install command. It upgrades/repairs in place and
preserves the config, panel password, certificates, routes and
services; healthy certificates are not reissued.

### Uninstalling

```sh
sudo dargah uninstall           # keep config, certs, backups, fake site
sudo dargah uninstall --purge   # remove everything (asks first)
```

### Troubleshooting

- **Setup stops at a named step** — fix the cause and re-run the same
  command; it continues from there and preserves what already works.
- **Certificate fails (DNS-01)** — check the token has only
  *Zone → DNS → Edit* on the right zone and the domain really points
  at this server with the proxy off.
- **Certificate fails (HTTP-01)** — port 80 must reach this server;
  if another service owns it, it must serve the webroot.
- **Apply is blocked** — a certificate is missing for the fake site
  or an HTTP service; issue it from the panel or with
  `dargah cert issue --production`.
- **Panel does not open** — check `systemctl status dargah-panel
  nginx`, and that the panel domain resolves to the server (DNS only).
- **Forgot the panel password** — run `dargah set-password` on the
  server (see above); there is no recovery by email.

## Development

```sh
go build -o dargah ./cmd/dargah
./dargah init-config                 # writes ./dargah.json (0600)
./dargah set-password                # DARGAH_PANEL_PASSWORD or stdin
./dargah serve                       # panel on 127.0.0.1:18080/dargah
./dargah generate                    # renders out/stream.conf + out/gateway.conf
./dargah apply                       # backup -> nginx -t -> reload -> rollback
go test ./...
```

The generated `stream.conf` is a complete `stream { ... }` block;
`gateway.conf` belongs inside `http { ... }`. Include both from the
main `nginx.conf`, for example:

```nginx
include /etc/nginx/dargah/stream.conf;
http {
    include /etc/nginx/dargah/gateway.conf;
    # ...
}
```

Apply refuses to start — before any backup or file write — while a
certificate is missing: the fake site and every HTTP service domain
need a cert/key pair whose files exist, otherwise real nginx would
reject the generated `listen ... ssl` blocks. The panel itself still
starts without certificates; only apply is blocked, with a message
naming the section.

Apply targets, backup directory and the exact test/reload commands are
configurable under the `nginx` key in `dargah.json`. A `dry_run` flag
skips the test/reload commands for local development only — never use
it on a real server.

## Install

Requirements: nginx built with `--with-stream`,
`--with-stream_ssl_preread_module` and `--with-http_ssl_module` (distro
dynamic stream modules are also accepted), and the front/gateway/fake/
panel ports free. The installer checks all of this before changing
anything and stops with a clear message if something is missing.

```sh
go build -o dargah ./cmd/dargah
sudo ./dargah install --dry-run   # print the plan, change nothing
sudo ./dargah install
sudo dargah set-password --config /etc/dargah/dargah.json
```

Install lays down:

- binary at `/usr/local/bin/dargah`;
- config at `/etc/dargah/dargah.json` (mode `0600`), generated configs
  next to it (`stream.conf`, `gateway.conf` — safe placeholders until
  the first apply);
- backups in `/var/lib/dargah/backups`;
- the bundled fake site in `/var/www/dargah-fake`, only if that
  directory is empty — operator files are never overwritten;
- a systemd unit `dargah-panel` (panel on `127.0.0.1:18080` only);
- marker-delimited includes in `nginx.conf`: the stream include at top
  level, the gateway include inside `http { ... }`. `nginx.conf` is
  backed up first, `nginx -t` must pass, and any failure rolls every
  change back. If the `nginx.conf` structure is ambiguous (no `http`
  block, several, or an existing `stream` block) the installer refuses
  to edit it and says why.

Re-running `install` is safe: the config, panel password and user
files are preserved, includes are not duplicated. After installing,
configure certificates (a separate step) and run
`dargah apply --config /etc/dargah/dargah.json`.

For testing without root, `--destdir DIR` installs everything under a
prefix and skips systemctl:

```sh
./dargah install --destdir /tmp/dargah-root --nginx-conf /tmp/dargah-root/etc/nginx/nginx.conf
```

Uninstall removes the includes, unit and binary, validates with
`nginx -t`, and keeps config, certificates, backups and the fake
site. `--purge` removes those too, after confirmation:

```sh
sudo dargah uninstall           # keep data
sudo dargah uninstall --purge   # remove everything (asks first)
```

## Certificates

Dargah manages certificates for the fake-site domain
(`fake_site.domain`) and every HTTP service domain, with a built-in
ACME v2 client (standard library only). SNI route backends such as
REALITY keep their own certificates; Dargah never touches those.

Two challenge methods:

- **dns-01 via Cloudflare** (also works for wildcards): the API token
  comes from `CLOUDFLARE_API_TOKEN` or a `0600` token file
  (`/etc/dargah/cloudflare.token` by default) — never from the main
  config, never logged. The `_acme-challenge` TXT record is always
  deleted afterwards, success or failure.
- **http-01 via webroot**: challenge files are written under
  `certs.webroot` for whatever already owns port 80.

```sh
dargah cert status --config /etc/dargah/dargah.json
dargah cert issue  --config /etc/dargah/dargah.json              # staging by default
dargah cert issue  --config /etc/dargah/dargah.json --production # explicit production
dargah cert renew  --config /etc/dargah/dargah.json              # only when <30 days left
```

Staging is the default; production requires the explicit
`--production` flag (or `certs.production: true`). Certificates live
in `/etc/dargah/certs` (private keys `0600`). A new certificate is
validated (chain signatures, hostname, expiry, key pairing) before
it replaces the old one; replacement is atomic with a timestamped
backup, then the usual transactional nginx apply runs — if
`nginx -t` rejects it, the previous certificate, key and config are
restored. A lock file prevents concurrent renewals, and healthy
certificates are skipped to respect rate limits (`--force` overrides).

The installer also lays down a daily systemd timer
(`dargah-cert-renew.timer`, randomized delay up to 12h) that renews
certificates nearing expiry, and the panel dashboard shows each
domain's certificate state and days left, with issue/renew buttons.

## Roadmap

- [x] Config core (atomic writes, validation)
- [x] nginx generator: SNI stream front + HTTP services + fake site
- [x] Panel: password login, services/routes, add/delete
- [x] Panel authentication (PBKDF2 password hash, signed sessions)
- [x] Transactional apply: backup → `nginx -t` → reload → rollback
- [x] Fake-site templates
- [x] Certificate management (Let's Encrypt, HTTP-01 + Cloudflare DNS-01)
- [x] Installer with the same backup/rollback discipline
- [x] One-line install: install.sh bootstrap + interactive `dargah setup`
- [x] Bilingual panel (English/Persian) and documentation
- [ ] Stats from nginx logs; autoban + honeypot
- [ ] Telegram status bot (operator's own token, allow-listed chats only)
- [ ] Encrypted backups (local + optional offsite)

## License

MIT — see [LICENSE](LICENSE).
