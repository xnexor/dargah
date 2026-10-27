# Dargah (درگاه)

An nginx front panel: put nginx in front of your proxy cores, route TLS
by SNI without decrypting it (REALITY fronting), terminate and proxy
HTTP services, and let everything unrecognised fall through to a decoy
site — all from one config file shared by a CLI and a web panel.

Dargah is an original codebase written in Go. It compiles to a single
static binary and is designed for small VPS hosts.

> Status: **v0.1.0 — scaffold.** Config core, the nginx generator and a
> panel skeleton exist. Authentication, transactional apply and the
> installer are on the roadmap below and land before any real deployment.

## Why a front?

Today your core (e.g. Xray) usually sits directly on 443/8443/2053.
With a front, nginx takes the public ports and the core moves to
loopback ports that are invisible from the internet:

- clients keep dialling the same domains and ports — **their configs do
  not change**;
- nginx reads only the SNI and splices REALITY traffic to the core
  untouched;
- anything else lands on a real-looking website instead of the core.

## Safety rules (baked in, not bolted on)

1. Nothing is ever applied without a backup of the previous state.
2. Generated config is validated (`nginx -t`) before it goes live.
3. nginx is reloaded, never restarted, while it is running.
4. Any failure rolls back automatically.
5. The panel binds to loopback by default; it is reached through nginx
   over TLS, never exposed raw.

## Quick start (development)

```sh
go build -o dargah ./cmd/dargah
./dargah init-config                 # writes ./dargah.json (0600)
./dargah generate                    # renders out/stream.conf + out/gateway.conf
./dargah serve                       # panel skeleton on 127.0.0.1:18080/dargah
go test ./...
```

## Roadmap

- [x] Config core (atomic writes, validation)
- [x] nginx generator: SNI stream front + HTTP services + fake site
- [x] Panel skeleton
- [ ] Panel authentication (scrypt password hash, signed sessions)
- [ ] Transactional apply: backup → `nginx -t` → reload → rollback
- [ ] Fake-site templates
- [ ] Certificate management (Let's Encrypt, HTTP-01 + Cloudflare DNS-01)
- [ ] Installer with the same backup/rollback discipline
- [ ] Stats from nginx logs; autoban + honeypot
- [ ] Telegram status bot (operator's own token, allow-listed chats only)
- [ ] Encrypted backups (local + optional offsite)

## License

MIT — see [LICENSE](LICENSE).
