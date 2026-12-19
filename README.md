# shell-tunnel

[![CI](https://github.com/iyulab/shell-tunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/iyulab/shell-tunnel/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/shell-tunnel.svg)](https://crates.io/crates/shell-tunnel)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Ultra-lightweight remote shell gateway.**

A single binary that exposes command execution on a machine as a structured REST/WebSocket
API — typed JSON requests and responses, resource-style sessions — so scripts, tools, and
services can drive that machine programmatically.

**Not** a browser terminal or screen-sharing UI (cf. ttyd, gotty, wetty, sshx), not a
remote-desktop product, not a general-purpose tunneling / reverse-proxy product, not a
multi-user collaboration surface. The consumer is a program calling an API, not a person at
a terminal.

## Try it in 30 seconds

```bash
cargo install shell-tunnel      # or grab a release binary, below

shell-tunnel                    # listens on 127.0.0.1:3000, no auth: any local program can use it
```

From another terminal:

```bash
curl -X POST http://127.0.0.1:3000/api/v1/execute \
  -H "Content-Type: application/json" \
  -d '{"command":"echo hello"}'
# {"success":true,"exit_code":0,"output":"hello\n","stdout":"hello\n","stderr":"",
#  "duration_ms":5,"timed_out":false,"total_bytes":6,"truncated":false}
```

That body is from a Unix host. The same call on Windows answers `"hello\r\n"` with
`total_bytes: 7` — the command runs in the platform's own shell, so its line endings are the
platform's too.

That's the whole loop: run the binary, POST a command, get structured output. No config, no
account, no daemon. When you want auth or a public URL, add one flag at a time — the next
section shows each, including TLS on a relay you host. The gateway's own socket is plaintext.

## Install

```bash
cargo install shell-tunnel

# or a release binary (linux x64/arm64, macOS x64/arm64, windows x64)
curl -LO https://github.com/iyulab/shell-tunnel/releases/latest/download/shell-tunnel-linux-x64.tar.gz
tar xzf shell-tunnel-linux-x64.tar.gz && sudo mv shell-tunnel /usr/local/bin/
```

The Linux release binaries are statically linked (musl), so they run on any distribution —
Debian 12, RHEL 9 and Alpine included — with no glibc version to match. Release binaries can
update themselves: `shell-tunnel --update`.

## How it works

There is no separate server to install: **the binary *is* the server.** You run it on the
machine you want to control, it listens on an HTTP port, and clients drive that machine by
calling the API.

```
client ──HTTP/WS──▶ shell-tunnel (on the target machine) ──▶ shell
```

Behind NAT that port is not reachable on its own, so shell-tunnel can publish it for you —
either through a tunnel client (`--tunnel`) or through a relay you run yourself (`--relay`).
Only the server side ever needs inbound connectivity; a caller behind NAT is fine, because it
only makes outbound requests.

## Reaching a machine behind NAT

The intended shape: a target you cannot reach directly, a relay with a public address, and
you calling in from wherever.

```
target (NAT) ──dials out──▶ relay (public) ◀──you call── caller (NAT)
```

**On the relay host** — the only machine that needs an inbound port:

```bash
shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-self-signed --public-base https://relay.example.com
```

`--public-base` names the host; the advertised URL uses this relay's port (`8443`).
It generates a certificate and an enrolment token on first run and prints the exact command a
device needs — including the certificate fingerprint, so nothing has to be copied:

```
Devices join with:
    shell-tunnel --relay https://relay.example.com:8443 --enroll-token st_… --relay-fingerprint sha256:…
```

**On the target** — no port forwarding, it dials out:

```bash
shell-tunnel --relay https://relay.example.com:8443 --enroll-token st_… \
             --relay-fingerprint sha256:… -k my-api-key --preset operator
```

Run as a service, give the two secrets as `--enroll-token-file <file>` and
`SHELL_TUNNEL_API_KEY` instead: arguments are visible to every account that can list
processes. The commands the device runs do not inherit either variable.

**From anywhere** — the target is now reachable at `/d/<name>`:

```bash
curl -X POST https://relay.example.com:8443/d/<name>/api/v1/execute \
  -H "Authorization: Bearer my-api-key" \
  -H "Content-Type: application/json" \
  -d '{"command":"hostname"}'
```

To list what is attached without logging into any target:
`curl -H "Authorization: Bearer <enroll-token>" https://relay.example.com:8443/relay/v1/devices`.
Add `--panel 8444` to the relay and `http://localhost:8444/` on its machine shows the same at a
glance, with the devices that have left.

Add `--follow-relay-updates` to a device and upgrading the relay upgrades it: once idle, it
installs the relay's version from its GitHub release (checked against the release's
`SHA256SUMS`, and on Windows its signature) and restarts into it, rolling back if the new binary
cannot attach (`docs/USAGE.md`, «Following the relay's version»).

**Or give one device a local port** — the same API, at a shorter URL:

```bash
shell-tunnel connect --relay https://relay.example.com:8443 --enroll-token st_… --peer <name>
```

Everything then answers on `http://127.0.0.1:<port>/d/<name>/...`, and file transfers get
one thing calling the relay directly does not: `connect` also asks the relay to introduce
the two machines, and when their networks allow it the bytes go **straight to the device**
instead of through the relay's hop. It falls back to the relay whenever that does not work,
so nothing about `connect` itself needs configuring — but whether the introduction can
succeed at all depends on where the relay sits relative to the two machines
(`docs/USAGE.md` §5). Sessions and `/execute` always take the relay path; a WebSocket upgrade is refused
here (`501`) rather than forwarded, so call the relay URL directly for those.

No public relay of your own? `shell-tunnel --tunnel --preset operator` runs `cloudflared` and
prints a `trycloudflare.com` URL instead — quick to try, but Cloudflare documents it as
testing-only. See [docs/USAGE.md](docs/USAGE.md) for both paths in full.

## Moving files

The file API reaches what the account running the server reaches — the same places a
command it runs would. No flag needed:

```bash
shell-tunnel --require-auth --preset operator
```

Downloads are ordinary HTTP with `Range`, so an interrupted transfer resumes with the
same header any HTTP client already speaks. Uploads run as a session: declare the size
and SHA-256, send chunks, and the file appears at its destination only once the whole
thing verifies. That is the point of these endpoints: a large transfer that resumes and
verifies, rather than bytes piped through a command.

Resuming an upload is worth reading before you need it. A timeout on a chunk means the
outcome is **unknown**, not that the chunk was lost — the server may well have written
it — so asking the session where it is beats assuming the worst and starting over.
[USAGE §3.2](docs/USAGE.md) gives the two ways to ask, and the chunk size to use comes
from the server rather than from a constant in your client: it is smaller when the
device is reached through a relay.

Small edits need no session: `POST /api/v1/fs/mkdir`, `POST /api/v1/fs/move`, and
`PUT /api/v1/fs/file` for a file up to one chunk ([USAGE §3.1](docs/USAGE.md#31-files)).
None of them replaces a directory.

Directory removal is opt-in (`recursive=true`) and can be previewed (`dry_run=true`) —
a guard against a caller's mistake, not against a caller, since a token that can already
remove one file this way can remove anything the server can reach.

To confine them to one directory instead, name it:

```bash
shell-tunnel --fs-root /srv/deploy --require-auth --preset file-write
```

That confinement is worth something for a token holding `fs.read`/`fs.write` and **not**
`exec` — a deploy push, say. `--preset file-write` (`fs.read`, `fs.write`) and
`--preset file-read` (`fs.read`) are exactly those tokens, and they are the only presets
`--fs-root` genuinely confines: it is not a boundary against a token that can run
commands, since such a token can already read and write anything the server can. Pair a
`file-*` preset with `--fs-root` — without it the token reaches the whole machine, and
the startup banner says so.

## Allowing only the commands you named

`exec` is all or nothing. For a caller that should run a few fixed things and nothing
else — a deploy hook, a health probe, a remediation service — define those commands on
the machine and grant them one by one:

```json
{ "actions": { "restart-nginx": { "argv": ["systemctl", "restart", "nginx"] } } }
```

```bash
shell-tunnel --require-auth --capabilities action:restart-nginx --actions actions.json
curl -X POST -H "Authorization: Bearer $KEY" http://127.0.0.1:3000/api/v1/actions/restart-nginx
```

An action runs its argv directly, with no shell, and a caller's parameters are typed
values substituted into single arguments — see
[docs/USAGE.md §3.2](docs/USAGE.md#32-named-actions). To keep a person's `operator` key on the same
server, give each key its own scope in the config file
([§4](docs/USAGE.md#keys-with-their-own-scope)).

## A word on exposure

Publishing a shell means anyone holding the token can run commands as the user running
shell-tunnel. So a public path (`--tunnel` or `--relay`), or simply binding to a
non-loopback address, turns authentication on, generates a key if you gave none,
refuses `--no-auth`, scopes the issued token to `operator` instead of the
wildcard, and appends an audit trail to `shell-tunnel-audit.jsonl` in the working
directory (`--audit-log` puts it elsewhere). Naming a scope yourself still wins —
`--preset full-control` keeps the wildcard. Note what `operator` is and is not:
it holds every capability this version defines except `expose:*` — reaching a service
exposed with `--expose` is granted by name. A capability a later version adds is in
`operator` only if that version puts it there: 0.37.0 did with `checkpoint`, whose
files `exec` already reaches. The narrowing presets are `file-read` and
`file-write`, and `action:<id>` grants are narrower still. Keep rate limiting on, and treat the URL and token as credentials. TLS is not optional over the internet — `--tls-self-signed`
on the relay is one flag, and the fingerprint it prints keeps the connection
authenticated, not just encrypted. The startup banner states what is actually in force.

## Documentation

| | |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Operating guide — the flags, the endpoints, and what each failure means |
| [docs/openapi.json](docs/openapi.json) | Machine-readable API contract (OpenAPI 3.0) |

## Status

Implemented: sessions, one-shot and streaming execution, WebSocket, capability-scoped auth,
rate limiting, public exposure (Cloudflare tunnel or self-hosted relay), in-process TLS on the
relay with self-signed generation and fingerprint pinning, host-header checking, an append-only audit
trail, filesystem operations (list, read, write, make directories, move, delete, optionally
confined by `--fs-root`), background processes read by offset after they start, named actions
that a token can be granted instead of a shell, responses streamed through the relay, a device
following its relay's version, running as a Windows service, and HTTP services on the device's
loopback exposed behind the same keys and audit trail (`--expose`), and checkpoints of one folder
that it can be brought back to. On the roadmap: native MCP tools.

## License

MIT — see [LICENSE](LICENSE).
