# Dargah (درگاه)

An nginx front panel: put nginx in front of your proxy cores, route TLS
by SNI without decrypting it (REALITY fronting), terminate and proxy
HTTP services, and let everything unrecognised fall through to a decoy
site — all from one config file shared by a CLI and a web panel.

Dargah is an original codebase written in Go, using only the standard
library. It compiles to a single static binary and is designed for
small VPS hosts.

> Status: **v0.3.0 — panel and installer complete, not yet deployed.**
> The web panel (password login, services and SNI routes, add/delete,
> transactional apply), the installer/uninstaller and the bundled
> fake-site template are implemented and tested locally, including
> against a real nginx in an isolated prefix. Certificate management
> is still on the roadmap and lands before any real deployment.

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

A Persian RTL dashboard in the spirit of the panels operators already
know:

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

## Quick start (development)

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

## Roadmap

- [x] Config core (atomic writes, validation)
- [x] nginx generator: SNI stream front + HTTP services + fake site
- [x] Panel: password login, services/routes, add/delete
- [x] Panel authentication (PBKDF2 password hash, signed sessions)
- [x] Transactional apply: backup → `nginx -t` → reload → rollback
- [x] Fake-site templates
- [ ] Certificate management (Let's Encrypt, HTTP-01 + Cloudflare DNS-01)
- [x] Installer with the same backup/rollback discipline
- [ ] Stats from nginx logs; autoban + honeypot
- [ ] Telegram status bot (operator's own token, allow-listed chats only)
- [ ] Encrypted backups (local + optional offsite)

## License

MIT — see [LICENSE](LICENSE).
