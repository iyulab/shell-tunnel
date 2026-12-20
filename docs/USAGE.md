# shell-tunnel — operating guide

Complete reference for running shell-tunnel and calling its API. The
[README](../README.md) is the introduction; this is the working document.
[`openapi.json`](openapi.json) is the machine-readable contract for the HTTP API.

- [0. Quickest start](#0-quickest-start)
- [1. Choosing how to reach the machine](#1-choosing-how-to-reach-the-machine)
- [2. Running it](#2-running-it)
- [3. Calling the API](#3-calling-the-api)
- [4. Authentication and capabilities](#4-authentication-and-capabilities)
- [5. Self-hosted relay](#5-self-hosted-relay)
- [6. CLI reference](#6-cli-reference)
- [7. Configuration file](#7-configuration-file)
- [8. Failure modes](#8-failure-modes)
- [9. Build features](#9-build-features)
- [10. Limits](#10-limits)

---

## 0. Quickest start

Local, no configuration:

```bash
shell-tunnel                                   # 127.0.0.1:3000, no auth
curl -X POST http://127.0.0.1:3000/api/v1/execute \
  -H "Content-Type: application/json" -d '{"command":"echo hello"}'
```

Reachable from the internet, one relay and one flag — the relay prints the exact
command each target needs:

```bash
# on a host with a public address
shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-self-signed --public-base https://relay.example.com

# on the machine you want to reach (behind NAT is fine)
shell-tunnel --relay https://relay.example.com:8443 --enroll-token <printed> \
             --relay-fingerprint <printed> -k <your-key> --preset operator
```

Everything after this adds one capability at a time. Pick the row that matches
your situation in §1, then read the section it points to.

---

## 1. Choosing how to reach the machine

The binary listens on a local port. Only that port needs to be reachable — and
only the *server* side needs inbound connectivity. A caller behind NAT is never
a problem, because callers only make outbound requests.

| Situation | Use | Command |
|---|---|---|
| Calling from the same machine | nothing | `shell-tunnel` |
| Machine has a reachable address | plain bind | `shell-tunnel -H 0.0.0.0 -p 8080 -k <key>` |
| Machine is behind NAT, want a URL now | tunnel | `shell-tunnel --tunnel` |
| Behind NAT, no third party in the path | relay | `shell-tunnel --relay <url> --enroll-token <t>` |
| Behind NAT, different tunnel client | custom | `shell-tunnel --tunnel-command "<cmd>"` |

Tunnel and relay are mutually exclusive; asking for both is refused at startup.

---

## 2. Running it

### Local only

```bash
shell-tunnel                      # 127.0.0.1:3000, no authentication
shell-tunnel --require-auth       # generates a key and prints it on stdout
shell-tunnel -k my-key --preset operator
```

Without authentication every program on this machine can run commands through it. A web
browser is one of those programs and acts for the pages open in it; since 0.34.0 what a
page of another origin asks for is refused
([§4](#web-pages-of-other-origins)).

### Public URL through a tunnel

```bash
shell-tunnel --tunnel --preset operator
```

Requires [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
on `PATH`; shell-tunnel neither bundles nor downloads it. Prints:

```
Public URL:  https://<random>.trycloudflare.com   (via cloudflared)
API key:     st_18c432ca0b988868_1376c761ea5f8453   (generated)
             not saved: a restart generates a new one and every existing caller is refused. Pass --api-key (or SHELL_TUNNEL_API_KEY) to keep it across restarts.
Try:         curl -X POST https://<random>.trycloudflare.com/api/v1/execute ...
```

Any other tunnel client works through `--tunnel-command`; the first URL it
prints is used. The local address is exported to that command as
`SHELL_TUNNEL_LOCAL_ADDR` / `SHELL_TUNNEL_LOCAL_PORT`.

```bash
shell-tunnel --tunnel-command "ngrok http 3000" --preset operator
shell-tunnel --tunnel-command "bore local 3000 --to bore.pub" --preset operator
```

Cloudflare documents quick tunnels as **testing/development only**: no SLA, a
new URL on every restart, ~200 concurrent in-flight requests, no SSE
(WebSockets do work). For anything durable use a named Cloudflare tunnel,
another provider, or the relay.

### Attached to a relay

See [§5](#5-self-hosted-relay).

### What else a reachable server does

Two things the table below doesn't cover:

- a warning, not a refusal, is printed if rate limiting is disabled — turning it
  off is a legitimate, deliberate choice, so it stays a warning
- only a *generated* key is echoed — a key you supplied is never written to stdout

### What reachability changes

The defaults follow the reachability you asked for. There is no flag to pick a
posture — the bind address and the public path decide it.

| | Loopback bind, no tunnel or relay | Tunnel, relay, or a non-loopback bind |
|---|---|---|
| Authentication | as configured | **required**; a key is generated if none is given |
| Issued token | full control (wildcard) | **`operator`** — a list rather than everything: no `expose:*`, and a later capability is in it only if that version adds it ([§4](#4-authentication-and-capabilities)) |
| Audit trail | off | **on**, at `shell-tunnel-audit.jsonl` in the working directory unless `--audit-log` says otherwise |
| `--no-auth` | honoured | **refused** |

These rows are not all the same kind of rule. Authentication and the `--no-auth`
refusal are *enforced*: nothing you pass turns them off on a reachable server.
The audit trail is enforced only in that one exists — `--audit-log` moves it.
The issued token's scope is a *default*: naming a scope explicitly (`--preset`,
`--capabilities`) always wins over it, and `--preset full-control` keeps the
wildcard on a reachable server.

A non-loopback bind counts on its own: a LAN is other people's machines. Host
checking (`--allow-host`) answers a different question — which names this server
responds to — and does not narrow what a token can do.

### Surviving a reboot

Losing the connection is already handled: a relay-attached device reconnects
with backoff, and `--device-name` (defaulting to the machine's name) keeps the
same public URL across reconnects. Losing the *process* is not — nothing starts
shell-tunnel again after a reboot, so unattended operation means a service unit.

**Pin these first. Each one changes on restart if you leave it out, and each
break is silent from the server's side:**

| Leave it out | What breaks on restart |
|---|---|
| `-k <key>` (and no `SHELL_TUNNEL_API_KEY` or configured key) | a new key is generated, and every existing caller gets `401`. The new key is only on the console, and the banner warns when it generated one. Behind a relay this is the quietest of the three: `--device-name` keeps the URL alive, so the address you handed out goes on answering — with `401` to everyone. |
| `--device-name <n>` | defaults to the machine's name, which is stable — but if you set one, keep setting it, or the device URL moves |
| `--enroll-token <t>` **on the relay** (or its file, or `SHELL_TUNNEL_ENROLL_TOKEN`) | a new one is generated and stored nowhere, so every attached device's join line stops working. The devices retry quietly in backoff; nothing says why. The relay's own banner warns when it generated one. |

**Moving a device you started by hand into a service.** Start the service with the
same `--device-name` while the hand-started process is still running: the relay gives
the name to whichever process attached last, tells the other one, and that one exits
(`another process attached to the relay as '<name>' …`, exit status 3). Nothing else is
needed — the device's URL changes hands without a gap. This needs both the relay and the
device at 0.26.0 or later:

- **An older relay** routes by name alone: once the service has taken the name, ending
  the hand-started process takes the *service* off the relay too, and it does not notice
  (`502 device is not connected` until it restarts). Stop the hand-started process
  first, then start the service.
- **An older device** that is replaced is not told it was: it stays running and
  connected, answering nothing. Stop it — with a 0.26.0 relay that no longer disturbs
  the process that replaced it.

Two processes that both keep one name — two services, or a service manager that
restarts the one that exited — take it from each other on every restart. The exit line
above is the sign: give them different names.

**That ending has an exit status of its own, 3, so a service manager can leave it
alone.** Every other ending of a running device is a failure worth restarting; this one
is the opposite, since a restarted device takes its name back. The systemd unit below
says so with `RestartPreventExitStatus=3`. A Windows service reports this ending to the
service manager as a clean stop, so its restart actions do not fire on it. Before
0.27.0 this ending exited 1, indistinguishable from a failure.

Use a relay rather than a tunnel for anything unattended. A quick tunnel gets a
new URL on every restart, and the server exits when the tunnel client does; a
relay-attached device keeps one URL.

```ini
# systemd: /etc/systemd/system/shell-tunnel.service
[Unit]
Description=shell-tunnel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/shell-tunnel --relay https://relay.example.com:8443 --enroll-token-file /etc/shell-tunnel/enroll-token --relay-fingerprint sha256:... --preset operator --audit-log /var/log/shell-tunnel.jsonl
# SHELL_TUNNEL_API_KEY=<key> — this file and the token file readable by the service account only
EnvironmentFile=/etc/shell-tunnel/env
Restart=always
RestartSec=5
# 3: another process took this device's name — restarting would take it back
RestartPreventExitStatus=3
User=shell-tunnel

[Install]
WantedBy=multi-user.target
```

```powershell
# Windows: a service via sc.exe, one line, quoted as one binPath
sc.exe create shell-tunnel binPath= "\"C:\Program Files\shell-tunnel\shell-tunnel.exe\" --relay https://relay.example.com:8443 --enroll-token-file C:\ProgramData\shell-tunnel\enroll-token --relay-fingerprint sha256:... -c C:\ProgramData\shell-tunnel\config.json --preset operator" start= auto
sc.exe failure shell-tunnel reset= 86400 actions= restart/5000
sc.exe failureflag shell-tunnel 1
```

**The Windows service needs 0.27.0 or later.** Earlier binaries never answered the
service control manager, which kills a service that does not within 30 seconds:
`sc.exe start` failed with `1053` however the service was defined. The binary now
notices it was started as a service and answers — the same command line runs in a
console too, so test it there first, where an error is visible.

Three things differ from a console run:

- **The working directory is the executable's folder**, not `System32` where a
  service otherwise starts. A relative `--audit-log`, the relay's certificate
  files, or a config file resolve there — and the default audit trail of an
  exposed device lands there as well.
- **`sc.exe stop` ends it within a few seconds** and reports a clean stop. A command
  still running is given five seconds, then the process ends anyway.
- **`sc.exe failureflag shell-tunnel 1` is what makes the restart line above apply
  to a run that ended in an error.** Without it the service manager restarts only a
  process that crashed, and a device that stopped on an error stays stopped. The one
  ending it does not restart either way is the replaced device (exit status 3, above).

**Keep the log.** systemd's journal takes stderr; a Windows service and a scheduled
task throw it away. Add `--log-file C:\ProgramData\shell-tunnel\server.log` (since
0.36.0) and the same lines go to that file too, for a gateway, a relay and `connect`
alike. It rotates to `server.log.1` at 64 MiB, keeping one generation; `--log-max-bytes`
changes the size and `0` never rotates. A file that cannot be opened ends startup. So does
one inside `--fs-root` or `--checkpoint-root`, or the audit trail's own file. The banner, a refusal to start and
a crash message are not log lines: they go to the console streams only, so when a
service does not stay up, run the same command line in a console to read why.

The banner — the device's URL and any generated key — goes nowhere under a service,
since there is no console. Set `-k` rather than relying on a generated key, and read
the device's URL from `/relay/v1/devices` on the relay ([Finding attached
devices](#finding-attached-devices)).

```xml
<!-- launchd: ~/Library/LaunchAgents/com.example.shell-tunnel.plist -->
<key>ProgramArguments</key>
<array>
  <string>/usr/local/bin/shell-tunnel</string>
  <string>--relay</string><string>https://relay.example.com:8443</string>
  <string>--enroll-token-file</string><string>/usr/local/etc/shell-tunnel/enroll-token</string>
  <string>-c</string><string>/usr/local/etc/shell-tunnel/config.json</string>
</array>
<key>KeepAlive</key><true/>
```

**Keep both secrets off the command line.** A process's arguments are readable
by every account on the machine (`ps`, Task Manager), so `--enroll-token <t>` and
`-k <key>` in a service definition publish them there. The examples above take
the enrolment token from a file (`--enroll-token-file`, since 0.35.0 — the file's
content with surrounding whitespace removed) and the API key from the
environment or a config file (`security.auth.api_keys`, with `"enabled": true`).
`SHELL_TUNNEL_ENROLL_TOKEN` works as well. Make those files readable by the
service's account only; the point is lost if they are not.

**The commands the device runs do not inherit either variable** (since 0.35.0).
`SHELL_TUNNEL_API_KEY` and `SHELL_TUNNEL_ENROLL_TOKEN` are removed from the
environment every command, named action and background process starts with, so
a program that prints or logs its environment — and whatever a command leaves
running — no longer carries them. Before 0.35.0 they were inherited. A request
that sets one of them in its own `env` still gets the value it set, and any
other variable in the server's environment is still inherited.

This does not hide them from a caller who can read the server's files. A command
runs as the server's account, which can read the server's own environment
(`/proc/<pid>/environ` on Linux) and the token file, so a token holding `exec`
can. So can a token holding only `fs.read`, when the file API reaches those
files — and without `--fs-root` it reaches the whole machine. Keep the token file
and the environment or config file outside `--fs-root`, and count `exec` and an
unconfined `fs.read` as able to read both. What the removal does protect is
output that shows the environment a program was given — a named action's, a
background process's, a log's.

Treat the enrolment token as rotatable — a relay restarted with a new token
invalidates every device's join line at once, which is the recovery path as well
as the hazard.

**What a reboot takes with it, by design:**

- Every session under `/api/v1/sessions`. They live in memory; a client that
  held a session id gets `404` and opens a new one.
- Every upload in flight. Its staging file is left behind and swept as an
  orphan; the transfer starts over rather than resuming.
- A checkpoint being saved (§3.5). It reads `failed`, `interrupted`; the ones
  already `ready` are on disk and stay.

Neither is recovered on restart, and neither is a failure to report — but a
caller that assumes a session id outlives the process will see it as one.

### Following the relay's version

`--follow-relay-updates` makes a relay-attached device update itself to the version
its relay runs, so upgrading a fleet is upgrading the relay. It is off unless asked
for: replacing the running binary with one fetched from the network is a change this
program makes only when told to.

**Which version.** Exactly the one the relay reports when the device attaches (relays
report their version since 0.28.0), and only when it is newer than the device's — a
device never moves down. It is downloaded from this project's GitHub release of that
version; nothing asks GitHub for "the latest".

**When.** Once the device has been idle for 60 seconds without a break — no request
being served, no response still on its way out through the relay, no command running in
a session, no background process running, no upload open, no checkpoint being saved, removed
or restored — and then after a
random delay of up to five minutes, so a fleet that saw one relay restart does not
restart all at once. A session that merely exists does not count as busy. The device
then answers every request except `/health` with `503 this device is restarting to
finish an update; retry shortly` and `Retry-After: 30` until the new binary is up.

**What is checked before it replaces anything.** The archive's SHA-256 must match the
release's own `SHA256SUMS`. On Windows the binary must carry a valid Authenticode
signature from the publisher that signs these releases (`IYULAB INC.`); a binary
validly signed by anyone else is refused. Everywhere, the new binary must answer
`--version` with the expected version. On Linux and macOS there is no signature to
check — the guarantee is HTTPS to GitHub plus the checksum published in the same
release, which protects against a corrupted or swapped download but not against a
compromised release.

**How it restarts.** On Linux and macOS the process replaces itself in place: same
pid, same arguments, nothing for a supervisor to do. On Windows it cannot, so it exits
with status **4** — a failure on purpose — and relies on whatever runs it to start it
again. Under a Windows service that means the failure actions from the recipe above,
*both* lines: `sc.exe failure … actions= restart/5000` and `sc.exe failureflag … 1`.
Without the second, the service manager does not restart a process that exited on
purpose, and the device would stay down after its first update. A service that lacks
them is refused at startup, with the two commands in the log; a Windows console run is
allowed, with a banner line saying nothing will start it again. A wrapper script that
restarts the device should treat 3 as "stop" and every other ending, 4 included, as
"start again".

**Proving the new binary.** The new binary has 90 seconds to attach to the relay. If
it does, the update is recorded as applied. If it does not, the previous binary is put
back, the one that failed is kept beside it as `<exe>.failed`, and the device restarts
into the old one; that version is tried again after six hours. If the relay refuses the
new version outright (`unsupported-version`, `bad-handshake`), or the new binary dies
twice before it can attach, the version is abandoned — never followed again by that
device. A relay that refuses the *token* is not the new binary's fault, and does not
roll it back.

**Files it keeps next to the executable** — so the account running the device must be
able to create files in that directory, which is checked at startup:

| File | What it is |
|---|---|
| `shell-tunnel.update.json` | Which update is on probation, which versions are abandoned, when to try again. Delete it to forget all three. |
| `<exe>.prev` | The binary the last update replaced, kept until the next update. Put it back by hand to undo an update. |
| `<exe>.failed` | A binary that was rolled back. |
| `shell-tunnel.staged[.exe]` | A verified download waiting for the device to be idle. |

**Refused at startup** (exit 1, with the reason): `--follow-relay-updates` without
`--relay`; in a build without the `self-update` and `relay-client` features; when the
API key was generated for this start (the next start would generate a different one —
pass `-k` or set it in the config file); when the executable's directory is not
writable; and on a Windows service without the restart policy above.

An update waits for running commands, open uploads and running background processes
([§3.3](#33-background-processes)) — a device with a long-running one is not updated
until it ends — but it is still a restart: a
session that exists without a command running in it is gone afterwards, exactly as
after a reboot (above). With an audit trail configured, each step is recorded:
`update.available`, `update.waiting`, `update.applying`, `update.applied`,
`update.rolled-back`, `update.failed` ([Audit trail](#audit-trail)).

---

## 3. Calling the API

Base URL is whatever the server prints: `http://127.0.0.1:3000`, a tunnel URL,
or `<relay>/d/<device-id>`.

### One-shot execution

```bash
curl -X POST "$BASE/api/v1/execute" \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"command":"echo hello"}'
```

Request fields: `command` (required), `working_dir`, `env` (object),
`timeout_secs` (default 30, range 1–300), `max_output_bytes` (default 1 MiB,
ceiling 8 MiB).

Both bounds are **clamped rather than refused**: a `timeout_secs` above 300 asks
for as long as possible and gets 300, and `0` asks for the shortest timeout there
is and gets 1 — not a deadline that has already passed. The response says which
limits the command ran under, `timeout_secs` and `max_output_bytes` (since 0.34.0),
and `timed_out` and `duration_ms` say what happened. The same
range applies to a `timeout_secs` sent over the WebSocket (*Streaming* below);
one execute path enforces it for both.

Clamping starts at zero. **A negative `timeout_secs` is refused with `422`**,
before any of the above applies, because the field is an unsigned integer and
the value never becomes a number the clamp could see. To a consumer reading
`minimum: 1` off the schema, `-1` and `0` are equally out of range and the two
behave differently — the boundary is the field's type, which the schema calls
`integer`. Until 0.21.0 neither bound was enforced
anywhere — `docs/openapi.json` had declared 1–300 throughout while the server
accepted and honoured anything, and this page named only the default.

`command` is the **whole command line**, and there is no `args` array — unlike
`spawn`-style APIs, where the program and its arguments are separate. Sending
one is refused (see below), which it was not before 0.15.0: `{"command":"cmd",
"args":["/c","echo","hi"]}` used to drop the `args`, start a bare shell, and
answer `success: true, exit_code: 0` without running the command.

**The string is handed to a shell as written**, so quoting, redirection, pipes
and `&&` are the shell's to interpret, and quoting a path with spaces works the
way it does at a prompt:

```bash
curl -X POST http://127.0.0.1:3000/api/v1/execute \
  -H "Content-Type: application/json" \
  -d '{"command":"dir /b \"C:\\Program Files\\Common Files\""}'
```

That shell is `cmd /c` on Windows and `/bin/sh -c` on Unix, on **both**
`/execute` and a session's execute (*Sessions* below) — a session runs each
command in a fresh shell of its own, not in a persistent one, and there is no
way to ask for a different one. Neither does a session carry state between
calls: `set FOO=bar` followed by `echo %FOO%` prints `%FOO%`.

Before 0.15.1 a quote in `command` reached the Windows shell as `\"`, so
`dir /b "C:\Program Files"` was a syntax error and `powershell -c "a | b"` ran
only `a`. A path containing a space had no working form at all.

**Four kinds of request are refused with `422`, and nothing runs** (since 0.34.0):

| `code` | When |
|---|---|
| `EMPTY_COMMAND` | `command` is empty or only whitespace. Before, it succeeded having done nothing |
| `MULTILINE_COMMAND` | **Windows only**: `command` has more than one line. `cmd /c` ran the first, dropped the rest and answered `success: true`; a lone carriage return was dropped and joined its neighbours. Line breaks before or after a single line are accepted. Join commands with `&&` or `&`, or write a script file (`PUT .../fs/file`, §3.1) and run it. On Unix `sh -c` runs every line, so nothing is refused |
| `INVALID_COMMAND` | `command` contains a NUL character |
| `WORKING_DIR_UNUSABLE` | `working_dir` does not exist, is not a directory, or on Unix cannot be entered. Before, this was a `500` |

The body is `{"code":"…","message":"…"}`. A background process (§3.3) is refused on
the same grounds, in that route's form: `{"error":"multiline-command", …}`, with
`empty-command`, `invalid-command` and `working-dir-unusable`. Over a WebSocket the
refusal is an `error` message carrying the same `code` as above.

**A field this server does not recognise is refused, not ignored.** Misspell one
— `workingDir` for `working_dir`, `timeoutSecs` for `timeout_secs` — and the
request fails naming the field and listing the accepted ones, rather than
running with that field's default and reporting success. This matters most on
`DELETE .../fs/file`, where `?dryRun=true` used to delete the file it was asked
to preview (§3.1). The refusal is **422** for a JSON body and **400** for a
query string; the codes differ because the body and the query string are parsed
by different layers, and the message is the same in both.

```json
{"success":true,"exit_code":0,"output":"hello\n","stdout":"hello\n","stderr":"",
 "duration_ms":5,"timed_out":false,"total_bytes":6,"truncated":false,
 "timeout_secs":30,"max_output_bytes":1048576}
```

`output` is stdout and stderr together, in the order they arrived; `stdout` and
`stderr` are the same text split by the pipe it came through, so a program can
tell a command's result from its warnings and progress lines. Before 0.31.0 only
`output` existed. The order inside `output` is the order the server read the two
pipes, not the order the command wrote them — nothing reading two pipes can see
that (a terminal cannot either). On timeout, `timed_out` is `true` and the
whole process tree is killed.

**`stdin` gives the command input.** The text is written to the command's
standard input, which is then closed, so a command that reads to end-of-file —
`sort`, `jq`, `python -` — finishes on its own. Data passed this way never goes
through the command line, so it needs no quoting:

```bash
curl -X POST "$BASE/api/v1/execute" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"command":"sort","stdin":"pear\napple\n"}'
# {"success":true,"exit_code":0,"output":"apple\npear\n","stdout":"apple\npear\n",
#  "stderr":"","duration_ms":24,"timed_out":false,"total_bytes":11,"truncated":false,
#  "stdin_written":11,"timeout_secs":30,"max_output_bytes":1048576}
```

`stdin_written` is how much of the input the command's stdin accepted. It is
smaller than the input when the command exited, or closed its stdin, before
taking all of it — a command that never reads stdin takes at most what fits in
the pipe. It is absent when the request had no `stdin`. Without `stdin` a
command reads an empty input, as it always has. The field is text: a JSON
string cannot carry arbitrary bytes, so binary input goes to a background
process instead (§3.3), whose stdin route takes a raw body. The whole request
body, `stdin` included, is limited to 2 MiB — larger is refused with `413` before
anything runs; for more input than that, use a background process. The same
field works on a session's execute, and — since 0.32.0 — on the WebSocket `execute`
message, whose `result` then carries `stdin_written` too.

A command runs with the server's own environment, passed through unchanged: the
server adds no variable of its own. Before 0.29.0 it added one — `RUST_LOG`, set
to the server's log level whether or not the server was started with it — so
Rust tools a command ran logged into its `output` at that level.

**A process the command leaves running is left running, unless the server was
started with `--kill-orphans`.** `some-daemon &`, or `start /b …` on Windows,
returns as soon as the shell itself does: the call does not wait for what the
command started, and the response is not held back for it. A timeout kills the
whole tree, as above; by default a command that exits on its own has nothing
killed for it. Such a process inherits the command's output pipes, so the server
stops reading them shortly after the response is sent rather than waiting for the
process to exit — anything it prints later goes nowhere. Its lifetime is the
caller's to manage; this server does not supervise it, and no endpoint lists or
stops it.

`--kill-orphans` (§6) reverses that one part: whatever the command started is
ended when the command ends, on every exit path including the timeout one. It is
off by default because the two behaviours are both legitimate and only the
operator knows which applies — a machine used to *launch* services wants the
default, and a machine running untrusted or throwaway commands wants the flag.
Output already produced is still collected either way; what the process would
have printed after being killed is not. There is no per-request form of this: it
is a property of the machine, so the same command line means the same thing
whoever sends it.

A server started with it says so on startup, under an `Orphans:` heading; one
running the default prints nothing there, since the default is the behaviour
described above. Until 0.21.1 neither did, and the two banners were identical —
so a machine on which daemons quietly died with the request that started them
could only be told apart from a normal one by reading the process's command
line.

**Output is capped.** `output` carries at most `max_output_bytes` — 1 MiB unless
the request says otherwise — and `total_bytes` reports what the command actually
produced. When the two differ, `truncated` is `true`. The cap is spent once, in
arrival order, across both streams: `stdout` and `stderr` together hold exactly
what `output` holds, so a response carries at most twice the cap in text — and a
command that floods stdout can use the whole cap before its stderr arrives:

```bash
curl -X POST "$BASE/api/v1/execute" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"command":"cat big.log","max_output_bytes":4096}'
# {"success":true,"exit_code":0,"output":"…4096 bytes…","duration_ms":31,
#  "timed_out":false,"total_bytes":65536,"truncated":true,"max_output_bytes":4096,…}
```

`truncated` is always present, including when `false`, so a complete answer
never has to be inferred from a missing field. A request may lower the cap or
raise it to the 8 MiB ceiling; a larger value is clamped rather than refused,
and there is no way to disable the cap — an uncapped response is one the relay
cannot deliver (§10). To read more than the cap allows, write the output to a
file and fetch it with `GET /api/v1/fs/file`, which supports `Range`.

**Output text** is UTF-8 when the bytes are UTF-8, and — on Windows — the machine's
OEM code page when they are not. A console program writes in that page (949 on a
Korean system, 437 or 850 on a Western one), and reading its bytes as UTF-8 loses every
non-ASCII character in a way the caller cannot undo. `output`, `stdout` and `stderr`
are read run by run: a stretch of non-ASCII bytes between ASCII ones is taken as UTF-8
if it is valid UTF-8 and as the OEM page otherwise, so one command can print UTF-8 from
one program and a localized `cmd` error in the same output. When any of it was read
from a code page the response carries `output_encoding` (`"cp949"`); it is absent
otherwise, which is the usual case. Not known: the page a command *actually* wrote in —
one that switched its own console (`chcp 437`) and printed something that is not UTF-8
is still read as the OEM page. A Windows whose system code page is already UTF-8 (the
"Beta: Use Unicode UTF-8" setting) and every Unix have no page to fall back to: bytes
that are not UTF-8 arrive as U+FFFD there, as they always did. A WebSocket consumer gets
the same text per chunk, with a character the pipe happened to split held until its
other half arrives.

**Control characters are kept** (since 0.36.0): a NUL, an escape sequence or a backspace
the command wrote is in `output`, `stdout` and `stderr`, JSON-escaped (`\u0000`,
`\u001b`), so `git ls-files -z` or `find -print0` can be split on the NUL. Nothing is
removed for display; a caller that shows the text to a person strips what it does not
want. Earlier versions removed every control character except tab, CR and LF from these
three fields, while a background process and a WebSocket returned them.

The cap applies to the collected result, not to the stream. A WebSocket consumer
**that keeps reading** receives every chunk regardless of the cap; one that stops
reading while its command runs on can miss chunks produced after that command's
timeout has passed (§4 says what that costs and why). `total_bytes` on the
`result` message counts what the command produced either way, which is how the
two are told apart.

### Sessions

```bash
curl -X POST "$BASE/api/v1/sessions" -H "Authorization: Bearer $KEY"
# {"session_id":1,"session_id_str":"sess-00000001"}

curl -X POST "$BASE/api/v1/sessions/1/execute" -H "Authorization: Bearer $KEY" \
     -H "Content-Type: application/json" -d '{"command":"pwd","working_dir":"/srv"}'

curl "$BASE/api/v1/sessions/1" -H "Authorization: Bearer $KEY"
# {"session_id":1,"running":false,"last_exit_code":0,"execution_count":1,"idle_seconds":0.4}

curl -X DELETE "$BASE/api/v1/sessions/1" -H "Authorization: Bearer $KEY"
```

**Create takes no fields.** The body may be omitted; sending one means sending
`{}`, and any field in it is refused with `422` naming the field. Sessions are
ready to execute the moment they are created.

**A session groups commands; it does not keep a shell alive.** Each execute runs
in its own `cmd /c` (Windows) or `sh -c` (Unix), the same as `/execute` — so
`set FOO=bar` is not visible to the next call and a `cd` does not persist.

Set the directory and the environment **on each execute**: `working_dir` and
`env` on `POST /api/v1/sessions/{id}/execute` do take effect (same request
fields as *One-shot execution* above), and using them beats a leading `cd`.
What a session gives you is an id the audit trail records against and a place
for streaming to attach.

Status reports `running` — whether a command is in flight right now. That is
the one thing `idle_seconds` cannot tell you: the clock is touched when a
command *starts* as well as when it ends, so a session thirty seconds into a
build and one that has been idle for thirty seconds report the same
`idle_seconds`.

It tracks the command, not the exchange around it and not the caller's presence.
Two situations show an observer something that looks like a contradiction, and
both are that distinction rather than an exception to it:

- **A direct caller that hangs up sees `false` while the command runs on.** The
  disconnect releases the *session*, not the command (below). Over a relay the
  same disconnect does nothing: the device replays each request to its own
  listener and reads that response to the end, so it never learns the caller
  left, and `running` stays `true` until the command finishes. Measured on both
  paths in the same minute — the direct one reads `false` about a second after
  the caller goes, the relayed one stays `true` for the command's full length.
- **A WebSocket consumer that reads slowly sees `false` while frames are still
  arriving.** The command is over; what remains is delivery. `execution_count`
  and the audit entry land at the end of delivery too, so a consumer that has
  stopped reading sees `running: false` and `execution_count: 0` together for a
  command that has already run — measured, 20 seconds after a 3-second command,
  both catching up the moment it resumed. Until 0.21.1 `running` reported the
  exchange instead, which closed that window at the cost of a much worse one: a
  consumer that never read again held the session `true` indefinitely, 75
  seconds measured on a command that died at its five-second deadline, and the
  sweep below could never reclaim it.

**A session left idle for an hour is swept.** It then answers `404` like any
other unknown id, and the trail records `session.expired` (§4) so an abandoned
session stays distinguishable from one you deleted. The sweep runs periodically
rather than on request, so an idle server reclaims them too. Until 0.21.0
nothing reclaimed a shell session at all: a client that created them and never
deleted them accumulated them for as long as the server ran.

**A session running a command is never swept**, however long its `idle_seconds`
reads — which matters precisely because of the quirk above, where a session mid
command and an abandoned one report the same figure. `running` is what parts
them, and a command's own deadline is bounded (§3, `timeout_secs`), so nothing
stays unsweepable indefinitely — which holds only because `running` follows the
command rather than the delivery of its output. It did not until 0.21.1, and a
consumer that stopped reading a session's WebSocket kept that session out of the
sweep for as long as it stayed away. To keep a session past the hour without a
command in it, **run a command in it** — that is the only thing that restarts the
clock. Reading its status does not: `idle_seconds` measures time since a command,
not since you last looked, which is the same figure it has always reported. A
consumer that holds a session open across gaps longer than an hour without
executing anything will find it gone.

**Hanging up does not cancel a command.** If you close the socket or drop the
HTTP request before its response, the command keeps running to its own end or
its timeout. Deleting the session does not stop it either — that removes the
bookkeeping and nothing else. This part holds on every path.

What a disconnect does to the *session* depends on the path, which is the first
bullet above. Reached directly, it releases the session at once — `running` goes
`false` rather than waiting for a result nobody is left to receive, so it reads
`false` while a command started in that session is still finishing. Reached
through a relay, it releases nothing, because nothing tells the device the
caller went away; `running` stays `true` for the command's full length and
`execution_count` rises when it ends, exactly as it would have without a
disconnect. Neither is wrong about the command, which runs to its own end
either way — they disagree about what a vanished caller means, and only one of
them can see that it vanished.

> **Changed in 0.20.0.** Create used to accept `shell`, `working_dir` and `env`;
> none of the three ever reached a command, and two of them were documented here
> as though they did. They are gone rather than wired up, because where a command
> runs is a per-execute decision and the per-execute fields already carry it.
> Status used to report `state` (a four-value internal enum, two of whose values
> this API never returned) and a `working_dir` echoed from creation that governed
> nothing; `running` replaces both.

### Streaming over WebSocket

Connect to `$BASE/api/v1/ws` (one-shot) or `$BASE/api/v1/sessions/<id>/ws`,
sending the same `Authorization` header. Messages are JSON, tagged by `type`:

| Direction | Message |
|---|---|
| → server | `{"type":"execute","command":"...","timeout_secs":30,"stdin":"..."}` — `stdin` optional (since 0.32.0), as on `POST /api/v1/execute` |
| ← server | `{"type":"output","data":"...","stream":"stdout","is_final":false}` — `stream` is `stdout` or `stderr` (since 0.31.0) |
| ← server | `{"type":"result","success":true,"exit_code":0,"duration_ms":5,"timed_out":false,"total_bytes":6,"timeout_secs":30}` — `timeout_secs` since 0.34.0 |
| ← server | `{"type":"error","code":"...","message":"..."}` |
| both | `{"type":"ping"}` / `{"type":"pong"}` |

The two directions are not equally strict, and the asymmetry is deliberate. A
message **to** the server carrying a field it does not recognise is answered
with `{"type":"error","code":"PARSE_ERROR"}` rather than being accepted with
that field dropped — `timeoutSecs` for `timeout_secs` otherwise ran the command
with no timeout and reported `timed_out: false`. A message **from** the server
may carry fields a given client does not know, so a consumer should ignore
those rather than reject the message; that is what lets a client keep working
against a later version. Sending a server-shaped message (`output`, `result`,
`error`) to the server is a `PARSE_ERROR` as of 0.15.0, where it was previously
ignored.

WebSockets work over a direct connection, through a tunnel, and through the
relay — but not through `connect`'s local port, which refuses an upgrade with
`501` (§5); reach the device at the relay's own URL for those. Server-sent
events do not pass through the relay.

**The server does not close an idle connection, and does not ping.** The
`ping`/`pong` pair above is client-driven: the server answers a ping it is sent
and never sends one, and there is no inactivity deadline — a connection that
says nothing is held for as long as it stays open. A client that wants to know
its connection is still live has to ask.

What that does *not* mean is that abandoned connections pile up. A client that
closes, exits, or crashes takes its socket down at the TCP level, and the server
reclaims it: measured at 600 connections opened and dropped in batches of 50, the
server's handle count stopped moving after the first two batches and was
identical at the twelfth.

A machine that loses power or its network sends no close at all. The system then
asks after it (TCP keepalive) and ends the connection when nothing answers: about
two hours after the last traffic on default settings, which are the system's own
(`net.ipv4.tcp_keepalive_time` on Linux). A connection that is merely quiet
answers and stays open. This goes for connections between machines, at the
server, the relay and a device, since 0.38.0; before, one like this with nothing left to send was
held until the process ended.

### Endpoints

| Method | Path | Capability |
|---|---|---|
| `GET` | `/health` | *(none, no auth)* |
| `GET` | `/api/v1` | *(any valid token)* |
| `GET` | `/api/v1/sessions` | `session.read` |
| `POST` | `/api/v1/sessions` | `session.manage` |
| `GET` | `/api/v1/sessions/{id}` | `session.read` |
| `DELETE` | `/api/v1/sessions/{id}` | `session.manage` |
| `POST` | `/api/v1/sessions/{id}/execute` | `exec` |
| `POST` | `/api/v1/execute` | `exec` |
| `WS` | `/api/v1/ws`, `/api/v1/sessions/{id}/ws` | `exec` |
| `GET` | `/api/v1/fs/list`, `/api/v1/fs/stat`, `/api/v1/fs/file` | `fs.read` |
| `DELETE`, `PUT` | `/api/v1/fs/file` | `fs.write` |
| `POST` | `/api/v1/fs/mkdir`, `/api/v1/fs/move` | `fs.write` |
| `POST` | `/api/v1/fs/uploads`, `/api/v1/fs/uploads/{id}/complete` | `fs.write` |
| `GET`, `PATCH`, `DELETE` | `/api/v1/fs/uploads/{id}` | `fs.write` |
| `GET` | `/api/v1/actions` | *(any valid token — the list is filtered to the token)* |
| `POST` | `/api/v1/actions/{id}` | `action:{id}` or `action:*` |
| `GET`, `POST` | `/api/v1/processes` | `exec` |
| `GET`, `DELETE` | `/api/v1/processes/{id}` | `exec` |
| `GET` | `/api/v1/processes/{id}/output` | `exec` |
| `POST` | `/api/v1/processes/{id}/stdin`, `/api/v1/processes/{id}/signal` | `exec` |
| `GET`, `POST` | `/api/v1/checkpoints` ([§3.5](#35-checkpoints)) | `checkpoint` |
| `GET`, `DELETE` | `/api/v1/checkpoints/{id}` | `checkpoint` |
| `POST` | `/api/v1/checkpoints/{id}/restore` | `checkpoint.restore` |
| any | `/x/{name}`, `/x/{name}/…` — an exposed service ([§3.4](#34-exposed-services)); key in `X-Shell-Tunnel-Key` | `expose:{name}` or `expose:*` |

`GET /api/v1/fs/uploads/{id}` needs `fs.write`, not `fs.read` — an upload session is a
write operation end to end, including checking where it left off. See [§3.1](#31-files)
for the file endpoints in full, and [§4](#4-authentication-and-capabilities) for why
`fs.read`/`fs.write` need to be requested explicitly. Relay-only endpoints are in
[§5](#5-self-hosted-relay).

### 3.1 Files

By default these reach whatever the account running the server reaches, and `path` is an
absolute path (`C:/data/x.bin`, `/srv/deploy/x.bin`; either separator works). Start with
`--fs-root <dir>` to confine them to one directory instead, and `path` becomes relative
to it. The startup banner names the effective scope either way.

On Windows the whole machine means the drives that answered when the server started. One
that appears later is not reached until a restart, and neither is one that did not answer
within 3 seconds at startup — a removable drive with no usable medium, a network drive
whose server is gone. The banner names those after the reachable ones (`File API: whole
machine (C:\, D:\); not reachable, did not answer at startup: E:\`), the log says the same
at `WARN`, and a request naming one is answered `403` like any path outside the scope,
without touching the drive. Before 0.26.0 such a drive kept the server from starting at
all, with nothing in its output saying why.

An entry the server's account cannot open — a protected system folder such as
`C:/System Volume Information` — is answered `403 path-escapes-root`, with or without
`--fs-root`: the same refusal as a path outside the scope, so that no answer says what
exists where a caller may not look. Before 0.28.0 its message spoke of "the configured
root" even when there was none.

A mapped network drive is reached by its letter, and named by it: `Z:/logs/app.log` in,
`Z:/logs/app.log` back in every `path` a response carries. Before 0.27.0 the names came
back in the share's own form (`UNC/<host>/<share>/logs/app.log`), which the server then
refused as a request path, so nothing listed under a mapped drive could be fetched by
the name it was listed under. A share is never addressed as `//host/share` directly;
map it to a letter on the machine running the server.

The confinement is worth something for a token holding `fs.read`/`fs.write` and **not**
`exec`. It is not a boundary against a token that can run commands, which can already
read and write anything the server can — see [§4](#4-authentication-and-capabilities).

`stat` and `list` share one entry shape:

```bash
curl "$BASE/api/v1/fs/stat?path=app/payload.bin"
# {"path":"app/payload.bin","size":6291456,"mtime_ms":1785399156632,"is_dir":false}

curl "$BASE/api/v1/fs/list?path=app"
# {"entries":[{"path":"app/payload.bin","size":6291456,"mtime_ms":1785399156632,"is_dir":false}]}
```

`list` is paginated by an opaque path cursor (`?cursor=...&limit=...`), not an offset —
entries are visited in path order, so a file added or removed mid-walk shifts which
entries fall on which page but never invalidates a cursor already handed out. Add
`&recursive=true` to walk subdirectories, `&hash=sha256` to get a content hash on every
file in that page (never per whole tree, so a large recursive listing cannot outrun the
relay's 120s request timeout).

**`limit` bounds the work, not only the response.** A page opens only what it needs to
reach the cursor and collect up to `limit` further entries — the directories on the way
to the cursor, plus each directory a returned entry itself turns out to be — never the
whole tree beneath `path`. Measured on a 20,200-entry tree (200 directories of 100 files
each): a `limit=1` first page took 1.5 ms, a `limit=10000` first page (the whole tree in
one response) took 54 ms, and paging all the way through at the default `limit=1000` —
21 pages, every entry — took 133 ms total. Until 0.22.0 every page
walked and sorted the entire subtree first and only then sliced out its page, so page
cost tracked the tree's size, not the page's; it does not any more.

- **A large `limit` no longer buys anything paging costs would otherwise lose** — with
  the per-page work bounded by what that page actually returns (plus the directories
  opened along the way), reading a tree through many small pages costs about the same,
  in total, as reading it through few large ones. A narrower `path` or
  `recursive=false` still narrows what a request touches, same as before.
- **The `hash` note above is still about hashing only** — a content hash is computed per
  entry in the page being built, never for entries outside it, independent of this
  section's change.

Memory now scales with how many directories are open on the frontier at once — roughly
the width of the tree along the path to the cursor, not its total size — rather than
holding every entry under `path` at once. Nothing here is unbounded over time in either
case: whatever a request holds is a spike released when the request ends.

`GET /api/v1/fs/file?path=...` serves the whole file, or a `Range` of it — ordinary HTTP,
so any client that already speaks `Range`/`If-Range` gets resumable downloads for free.

`DELETE` removes the named entry. A file, symlink, or other non-directory node needs no
flags — `204`, no body, the same answer this route has always given. A real directory
needs `recursive=true`; without it the request is refused with `400 recursive-required`
naming the flag, so a call meaning to remove one file cannot take a whole tree with it by
mistake. Add `dry_run=true` to see what a removal would take instead of doing it — the
same walk the removal itself uses, without touching anything:

```bash
curl -X DELETE "$BASE/api/v1/fs/file?path=app/build&recursive=true&dry_run=true"
# {"removed":3,"bytes":142311,"entries":["app/build/index.html","app/build/app.js","app/build"],
#  "truncated":false,"dry_run":true,"staging_in_tree":false,"uploads_into_tree":0}
```

Children are counted before their parent, so a directory follows its own contents in
`entries` rather than leading them — and falls off the list entirely once `limit` cuts it
short. `removed`/`bytes` still cover the whole tree regardless of where the list stops.

**A preview reports everything the removal would take, which can include the
`.shell-tunnel-uploads` directory that `list` hides.** The two disagree only while a
transfer is in flight — the directory is removed once the last transfer through it ends —
and `staging_in_tree: true` in the same response is what says so. The preview is not
filtering the trees it reports to match `list`: a preview that hid part of what the
removal would take would be the one lying, and this feature exists on the premise that
it does not.

Drop `dry_run` (or set it to `false`, the default) and the same request performs the
removal, answering the same body shape. `removed`/`bytes` are exact there — but only when
nothing failed. A tree holding an upload's **staging directory** is refused whole, `409
staging-in-tree`, rather than partly removed. What that covers depends on where staging
lives, which is not the same in both deployments (see the `.shell-tunnel-uploads` note
below): reaching the whole machine, staging sits beside the destination, so a removal
that would take a directory an upload is landing in is refused. Under `--fs-root`,
staging is one directory at the root of the jail, so **removing a subtree is not refused
for an upload merely destined inside it** — the removal proceeds, and the upload's later
`complete` recreates the path it needs and lands the file. Verified by running both.
Nothing is lost either way; the difference is whether the removal waits.

**`uploads_into_tree` is what tells you that, and it is the only thing that can.** It
counts the uploads in flight that will land inside the tree you just asked to remove.
`staging_in_tree` cannot answer this — it is about bytes an upload has *already written*,
and under `--fs-root` it is `false` for every tree except the jail root. So a removal
there answered `200` and then quietly came undone, with nothing in the response saying it
would; there is no endpoint that lists uploads in flight, so no follow-up call could have
told you either. Non-zero means **the removal is not final**: wait for those uploads, or
`DELETE` the sessions if you know them. It is a count and not a list of session ids
because an id belongs to whoever opened the session, and one caller's delete is not the
place to hand it to another. Both layouts report it, and it is on **every delete answer
that has a body** — tree or single entry, preview or removal, `0` included. (A successful
single-file removal answers `204` with no body at all, so there is nothing to carry it
there.) On a single file it counts an upload destined at *that exact path*: removing the
file is undone just the same when that upload completes.

```bash
curl -X DELETE "$BASE/api/v1/fs/file?path=tree2&recursive=true"
# {"removed":3,"bytes":5,"entries":["tree2/sub/keep.txt","tree2/sub","tree2"],
#  "truncated":false,"dry_run":false,"staging_in_tree":false,"uploads_into_tree":1}
#                                     ↑ nothing written was destroyed
#                                                              ↑ and one upload will put
#                                                                this tree back
``` **A preview is not refused there** — it
touches nothing, so there is no upload to protect it from, and "why can this tree not be
removed" is the question a preview exists to answer. It answers `200` with
`staging_in_tree: true`, which is what keeps a successful preview from reading as
permission to proceed; the removal itself is still refused while that is true. The field
is present on every preview, `false` included, so its absence never has to be
interpreted. A removal where some entries survived
answers `500 partial-delete` with those same fields plus `failures`, the paths that did
not go; a `dry_run` that could not enumerate everything answers `500 preview-incomplete`
instead — nothing was removed there, so its counts are a lower bound rather than exact.
The two share a body shape but not a meaning: treating them alike reports a deletion that
never happened.

**Spell it `dry_run`.** A parameter this server does not recognise is refused with
`400` rather than dropped, which it was not before 0.15.0: `?dryRun=true` used to fall
back to the default `false` and **delete the tree it was asked to preview**, answering
`204` — the same status an ordinary removal answers. The two spellings differed by one
letter's case and both looked like success. The refusal names the parameter and lists
the accepted ones.

`recursive` never had that failure mode, and the asymmetry is worth understanding
before adding a parameter here: omitting `recursive` is already a `400`, so a
misspelling of it lands on the refusal either way. `dry_run` is the opposite shape — an
opt-in to the *safer* behaviour — so dropping it silently left the destructive default
in place. An optional parameter that makes a request safer is only as reliable as the
server's willingness to reject a name it does not know.

This guards against a caller's mistake, not against a caller. A token holding `fs.write`
can already remove anything the server can reach, so `recursive` and `dry_run` exist to
keep an automated caller from taking more than it meant to — they are not a permission
boundary.

**The full upload round trip**, run against a local server with `--fs-root` set and no
auth (the same commands work with an `Authorization: Bearer <key>` header once auth is
on). Real output from a 6 MiB file, split into the default 4 MiB chunk size:

```bash
sha256sum payload.bin
# 94efbf93ba2381251901f7f7a62fe7d57647d3ea17714d6aa5e4f720aa7c210e

split -b 4194304 -d -a 3 payload.bin chunk-
```

```bash
# Open the session: declare the destination, total size, and whole-file digest.
curl -s -X POST "$BASE/api/v1/fs/uploads" \
  -H 'content-type: application/json' \
  -d '{"path":"app/payload.bin","size":6291456,"sha256":"94efbf93ba2381251901f7f7a62fe7d57647d3ea17714d6aa5e4f720aa7c210e"}'
# {"upload_id":"up-0000000000000000","offset":0,"chunk_size":4194304}
```

```bash
# Send each chunk. Content-Range names the offset the chunk starts at; a chunk
# that arrives twice is refused by position (409 offset-mismatch), not silently
# re-appended.
curl -s -X PATCH "$BASE/api/v1/fs/uploads/up-0000000000000000" \
  -H 'content-range: bytes 0-4194303/6291456' --data-binary @chunk-000
# {"upload_id":"up-0000000000000000","offset":4194304,"chunk_size":4194304}

curl -s -X PATCH "$BASE/api/v1/fs/uploads/up-0000000000000000" \
  -H 'content-range: bytes 4194304-6291455/6291456' --data-binary @chunk-001
# {"upload_id":"up-0000000000000000","offset":6291456,"chunk_size":4194304}
```

```bash
# After a drop, ask where to resume from instead of resending from zero.
curl -s "$BASE/api/v1/fs/uploads/up-0000000000000000"
# {"upload_id":"up-0000000000000000","offset":6291456,"chunk_size":4194304}
```

```bash
# Verify the digest and publish. Nothing appears at the destination before this
# call succeeds — the assembled bytes are renamed onto it atomically.
curl -s -X POST "$BASE/api/v1/fs/uploads/up-0000000000000000/complete"
# {"path":"app/payload.bin","sha256":"94efbf93ba2381251901f7f7a62fe7d57647d3ea17714d6aa5e4f720aa7c210e","size":6291456}
```

A checksum mismatch at `complete` returns `422 checksum-mismatch` with `expected` and
`actual` in the body and discards the session — there is nothing to resume, only a new
one to open. `DELETE .../uploads/{id}` abandons a session early, freeing its staged
bytes; an idle session is swept automatically after an hour either way, so an abandoned
transfer never accumulates forever.

**Session ids are lowercase hexadecimal** — `up-` followed by 16 hex digits, so
`up-000000000000000a` is serial 10: read the digits as hex, not decimal. They are
also not a dense sequence — a refused `POST /uploads` consumes a serial — so a serial
is not a count of sessions opened either. Read the id from the response that gives it
to you; do not generate or enumerate ids.

#### 3.2 Resuming after a timeout or a dropped connection — neither means the chunk was lost

**A timeout says the outcome is unknown, not that it failed.** The relay forwards a
whole chunk to the device and waits 120s for the answer; if the answer is late, the
caller gets `504` — but the device may already have received the chunk and written it.
Treating that as failure discards a transfer that actually succeeded, and a consumer
who did exactly that lost 12 MB of a 16 MB upload before resuming instead.

**A connection that ends with no status at all is the same case.** A `PATCH` whose
connection is reset or aborted mid-request — the client library reports a socket error,
not an HTTP response — has the same three possible endings as a timeout: the chunk never
arrived, it arrived and was written, or it was written and only the answer was lost. The
session knows which; the socket error does not. Ask it, exactly as below, rather than
resending from zero or giving up. A `503` that follows such a drop is different: it is
decided by the relay before anything is forwarded (§8), so nothing happened and the same
chunk is simply sent again.

A `504` is only reachable through a relay, so `$BASE` here is `https://relay.example.com/d/<device>`,
not the local `$BASE` from §3.1 — which is also why the session below advertises `262144`
rather than the 4 MiB direct default (§10). A dropped connection can happen on either path.

The session is the authority on what it holds. Two ways to ask, both fine:

```bash
# (a) Just resend the chunk you were sending. If it already landed, the refusal
#     carries the true offset — one round trip, no extra call.
curl -s -X PATCH "$BASE/api/v1/fs/uploads/up-0000000000000000" \
  -H 'content-range: bytes 1572864-2097151/16583118' --data-binary @chunk-003
# {"error":"offset-mismatch","message":"chunk does not continue from the session offset","offset":2097152}
#                                                                          ^ it did land — continue from here

# (b) Or ask outright, without sending bytes.
curl -s "$BASE/api/v1/fs/uploads/up-0000000000000000"
# {"upload_id":"up-0000000000000000","offset":2097152,"chunk_size":262144}
```

Either way, continue from the offset the server reports. Writing the same chunk twice
is not a risk the client has to manage: a chunk that does not start exactly at the
session's offset is refused before a single byte is written, so a duplicate cannot
corrupt the running digest.

**Retry on progress, not forever.** Recovering and hanging are different things: if the
offset has not moved after several attempts, the transfer is stuck and should fail
loudly rather than retry indefinitely.

**While a transfer is in flight the bytes live in a `.shell-tunnel-uploads`
directory**, beside the destination when the file API reaches the whole machine and at
the root of `--fs-root` when one is given. It is removed once the last transfer staging
through it ends — completed, abandoned, or swept — so a directory that receives an
upload does not keep a marker afterwards. `list` never shows it and `stat` and `delete`
refuse it by name while it exists, since a predictable session id would otherwise let
one caller reach into another's transfer.

#### Directories, moves and small files

Three writes that need no upload session (since 0.30.0). All take `fs.write`, resolve
every path the way the routes above do, refuse the reserved staging directory by name,
and leave an audit line (§4).

```bash
# Make a directory. parents=true also creates missing parents and accepts one that
# already exists — mkdir -p. Without it, a missing parent is 404 and an existing
# directory is 409 exists.
curl -s -X POST "$BASE/api/v1/fs/mkdir" -H 'Content-Type: application/json'   -d '{"path":"app/releases/v2","parents":true}'
# {"path":"app/releases/v2","created":true}

# Move or rename one entry. A file at the destination is replaced only with
# overwrite=true; a directory there is never replaced.
curl -s -X POST "$BASE/api/v1/fs/move" -H 'Content-Type: application/json'   -d '{"from":"app/current","to":"app/previous"}'
# {"from":"app/current","to":"app/previous","replaced":false}

# Write a whole small file in one request. overwrite=true to replace one.
curl -s -X PUT "$BASE/api/v1/fs/file?path=app/config.json" --data-binary @config.json
# {"path":"app/config.json","bytes":42,"sha256":"…","replaced":false}
```

**`move` renames; it does not copy.** Source and destination must be on one filesystem —
across two (two drives, or a mount point, with no `--fs-root`) it answers `409
cross-device` and nothing moves. A symlink named as `from` is moved as the link, not
as what it points to. A directory cannot be moved into itself (`400`), and the
destination's parent must already exist (`404`).

**`PUT` takes at most one upload chunk's worth** — the `chunk_size` an upload session
would advertise to the same caller (4 MiB by default, less through a relay). A larger
body answers `413 body-too-large` with `limit` in the body; send that file through
`POST /api/v1/fs/uploads`. The bytes are written into the staging directory and renamed
onto the destination, so a reader never sees half a file and a failed write leaves the
old one in place. The destination's parent must exist — make it with `mkdir` first.

**An upload in flight holds its destination.** `PUT` to the path an open upload names,
or a `move` of a tree an upload is destined into or of anything onto such a path, is
`409 destination-busy` — the upload would undo the write when it completed. A `PUT`
holds the path the same way for as long as it writes, and takes one of the upload
slots while it does (`429 too-many-uploads` when every slot is taken). A move of a
tree that holds staged bytes is `409 staging-in-tree`, as for `DELETE`.

---

### 3.2 Named actions

`exec` is all or nothing: a token holding it runs whatever the account running the
server can. A named action is the narrower grant — a command the machine's owner
defined, which a token can be allowed to run without being allowed to run anything
else. The definitions live on the machine, in a file passed with `--actions`, so the
caller cannot widen them: whoever runs the server decides what is runnable.

```json
{
  "actions": {
    "restart-nginx": { "argv": ["systemctl", "restart", "nginx"], "timeout_secs": 30 },
    "tail-log": {
      "argv": ["tail", "-n", "{lines}", "/var/log/{service}.log"],
      "params": {
        "lines":   { "type": "integer", "min": 1, "max": 1000 },
        "service": { "type": "enum", "values": ["nginx", "app"] }
      },
      "timeout_secs": 10,
      "working_dir": "/var/log"
    }
  }
}
```

```bash
shell-tunnel --relay ... -k central-key --capabilities 'action:*' --actions /etc/shell-tunnel/actions.json
```

**An action never reaches a shell.** `argv[0]` is the program and the rest are its
arguments, run directly — nothing between the server and the program interprets them.
A parameter is written `{name}` *inside* an argv element and becomes part of that one
argument, whatever its value: `/var/log/{service}.log` stays one argument. `argv[0]`
cannot contain a parameter, so the program is always the owner's choice. `{{` and `}}`
are literal braces.

**Parameters are typed, and the types are the only shapes a value can take:**

| `type` | Accepts | Notes |
|---|---|---|
| `enum` | a JSON string, one of `values` | |
| `integer` | a JSON whole number from `min` to `max` | both bounds are required. `"5"` and `5.0` are refused |
| `name` | a JSON string of 1–128 letters, digits, `.`, `_`, `-` | not starting with `-`, so it cannot be read as an option; not `.` or `..`, so it cannot step out of a directory it is joined to. For a file, service, or branch name |

There are no patterns. Every defined parameter is required; one the definition does not
name is refused rather than ignored, since a misspelt parameter that was silently
dropped is a call that did something other than what was asked. An action that needs an
argument only sometimes is two actions.

`timeout_secs` (optional) is clamped to the same 1–300 second range as `/execute`;
`working_dir` and `env` (a string map) are fixed by the definition — a caller cannot set
them. The file is read once at startup and refused whole if anything in it is wrong,
including a `working_dir` that does not exist — startup ends with exit status 2, naming
the file and the action. The program in `argv[0]` is not looked up then: it is found on
`PATH` when the action runs, and one that is not there answers `500`. Change the file by
restarting.

```bash
curl -H "Authorization: Bearer $KEY" "$BASE/api/v1/actions"
# {"actions":[{"id":"tail-log","params":{"lines":{"type":"integer","min":1,"max":1000},
#   "service":{"type":"enum","values":["nginx","app"]}},"timeout_secs":10}]}

curl -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  "$BASE/api/v1/actions/tail-log" -d '{"params":{"lines":50,"service":"nginx"}}'
# {"action":"tail-log","success":true,"exit_code":0,"output":"...","duration_ms":12,
#  "timed_out":false,"total_bytes":4096,"truncated":false,"timeout_secs":10,
#  "max_output_bytes":1048576,…}
```

The list shows only the actions this token may run, and never their argv — how an
action is carried out is the owner's to change without breaking whoever calls it. The
result has the same fields as `/execute`, plus `action`. An action without parameters
can be run with no body at all.

| Answer | When |
|---|---|
| `403` | the token holds neither `action:<id>` nor `action:*` — decided before the definitions are consulted, so a token cannot discover which actions exist by asking for them |
| `404` `ACTION_NOT_FOUND` | the token may run any action, and none has this id |
| `422` `INVALID_PARAMS` | a parameter is missing, unknown, or not a value its type accepts; `details` names it. Nothing ran |
| `400` | the body is not JSON, or carries a field other than `params` |

`--capabilities action:<id>` naming an action the file does not define, and
`--capabilities action:*` with no `--actions` file, are refused at startup: either would
issue a token that can do nothing, and nothing would say so until a caller was refused.

### 3.3 Background processes

`execute` waits for its command; a session's WebSocket streams output but loses what
arrives while nobody is connected. A background process is the third shape (since
0.30.0): start a command, get an id, and read its output **by offset** — now, later, from
another connection — for as long as the handle is kept.

```bash
# Start. stdin=true keeps a pipe to its stdin; otherwise it reads an empty one.
curl -s -X POST "$BASE/api/v1/processes" -H 'Content-Type: application/json'   -d '{"command":"cargo build --release","working_dir":"/srv/app"}'
# {"id":0,"command":"cargo build --release","pid":4711,"state":"running",
#  "started_at_ms":…,"stdout_end":0,"stderr_end":0,"stdout_start":0,"stderr_start":0,
#  "output_complete":false,"stdin_open":false,"stdin_pending":0}

# Read from an offset. wait_ms (at most 25000) waits for output when there is none yet,
# and answers as soon as some arrives. Ask again from `next`.
curl -s "$BASE/api/v1/processes/0/output?stream=stderr&since=0&wait_ms=20000"
# {"stream":"stderr","start":0,"next":312,"text":"   Compiling …","complete":false,
#  "state":"running","exit_code":null}

curl -s "$BASE/api/v1/processes/0"                       # state, exit_code, offsets
curl -s -X POST "$BASE/api/v1/processes/0/signal" -H 'Content-Type: application/json'   -d '{"signal":"terminate"}'                            # terminate | kill | interrupt
curl -s -X DELETE "$BASE/api/v1/processes/0"             # ends it if running, forgets it
```

**Offsets count every byte a stream ever produced**, so `next` from one read is the
`since` of the next, on any connection. Each stream keeps its newest 1 MiB; a `since` the
buffer no longer holds reads from the oldest byte it does, and `start` comes back larger
than `since` — the gap is what was discarded, never skipped silently. `text` is cut at a
character boundary (an incomplete multi-byte character waits for the next read), and
bytes that are not UTF-8 are read the way `execute` reads them (§3, *Output text*):
as the machine's OEM code page where there is one, with `output_encoding` naming it,
and as U+FFFD where there is not. `complete: true` means the process has ended
and everything it wrote has been read.

**Run through the platform shell**, as `execute` is (`cmd /c` or `/bin/sh -c`), with no
terminal. The process and everything it starts form one group: `kill` and `DELETE` end
the whole group. `terminate` is `SIGTERM` to the group on Linux and macOS and the same
as `kill` on Windows; `interrupt` (`SIGINT`) is `422 signal-unsupported` on Windows.
When the process exits on its own, what it left running survives unless the server was
started with `--kill-orphans` — the rule `execute` follows.

**A handle lives in the server's memory.** An exited process's handle is kept for an
hour, then forgotten; at most 64 handles exist at once (`429 too-many-processes`) —
delete the ones you are done with. **Stopping or restarting the server ends every
background process** it started, and a running one holds off `--follow-relay-updates`
(§2).

**A stdin write queues its body and waits for the process to take it.** `POST
…/stdin` answers `204` once all of it is in the process's stdin pipe, or `202
{"pending":N}` when its wait ends first — `wait_ms`, at most and by default 25000 — with
`N` bytes still queued. Queued input keeps going in after the answer; `stdin_pending`
on the handle says how much is left. Writes are taken in the order they arrive, and at
most 4 MiB may be queued (`409 stdin-backlog-full` past that — wait for the process to
read some). `close=true` closes stdin once everything queued is in. Input still queued
when the process exits, or closes its stdin, is dropped, and a write waiting on it
answers `409`. Since 0.31.0; before, a write held a server thread until the process had
read it, so writing more than a pipe holds to a process that never read waited for as
long as the process ran.

```bash
curl -s -X POST "$BASE/api/v1/processes" -H 'Content-Type: application/json' \
  -d '{"command":"sort","stdin":true}'
curl -s -X POST "$BASE/api/v1/processes/1/stdin?close=true" --data-binary @words.txt
# 204 — every byte is in; sort has its end-of-file
```

Through a relay this works as it does locally — each read is an ordinary request, and
a 25 s wait sits well inside the relay's per-request limit.

### 3.4 Exposed services

A machine reachable only through this server — behind NAT, through a relay — has no other
way in for the HTTP services running beside it: an inference API, a notebook, a dashboard,
a metrics exporter. `--expose` (since 0.32.0) puts one such service behind this server, at
`/x/<name>/…`, under the same keys, audit trail and relay path as everything else:

```bash
shell-tunnel --relay wss://relay.example.com:8443 --enroll-token $ENROLL \
  --device-name gpu-01 -k $KEY --preset operator --capabilities expose:llm \
  --expose llm=http://127.0.0.1:8080
```

```bash
# Through the relay; the same path works on the device's own address.
curl -s "$RELAY/d/gpu-01/x/llm/v1/models" \
  -H "X-Shell-Tunnel-Key: $KEY" \
  -H "Authorization: Bearer $SERVICE_TOKEN"
```

**What may be exposed.** `<name>=<url>`, repeatable. The URL must be plain `http://` on
this machine's loopback — `127.0.0.1`, `[::1]` or `localhost` — with an optional port
(80 if omitted) and an optional path prefix. Anything else ends startup: another host,
an `https://` upstream, a query in the URL, a name given twice. A name is 1–32
characters of `a`–`z`, `0`–`9` and `-`. The set is fixed when the server starts: no
request picks a destination, and nothing at runtime adds one. This is not a general
proxy.

**The key goes in its own header.** On `/x/…` the server's key is read from
`X-Shell-Tunnel-Key` — bare, without `Bearer` — and from nowhere else. `Authorization`
there belongs to the service and is passed to it untouched, so a service with its own
API key keeps it; a key of this server's sent in `Authorization` is not taken for one
(`401`). `X-Shell-Tunnel-Key` never reaches the service. An OpenAI-style client adds
the header with its `default_headers` option, with the base URL set to
`…/x/<name>/v1`.

**Granted by name.** A key needs `expose:<name>`, or `expose:*` for every exposed
service; the wildcard `*` covers both. **`operator` does not hold `expose:*`** — a key
scoped before a service was exposed does not reach it because the service now is — so
on a reachable server, where an unscoped key is `operator` (§4), add the grant:
`--preset operator --capabilities expose:<name>`. The startup banner names each
exposed service and says when the server's keys cannot reach one. A grant of
`expose:<name>` for a name that is not exposed, or `expose:*` with nothing exposed,
ends startup, as an undefined action does.

**What the service sees.** The path after `/x/<name>` is appended to the URL's path
prefix, still encoded as the caller sent it, with the query: `/x/llm/v1/models?x=1`
with `--expose llm=http://127.0.0.1:8080/api` asks for `/api/v1/models?x=1`. `Host`
is the upstream's own `host:port`. Hop-by-hop headers, `X-Shell-Tunnel-Key` and this
server's relay headers are dropped; every other header — `Authorization`,
`Content-Type`, `Accept`, cookies — is passed on. Each request is a fresh connection
with `Connection: close`.

**The answer is streamed.** Status and headers come back as the service sent them, and
the body as it is produced — a server-sent event stream or a model generating tokens
reaches the caller as it goes, locally and through a relay (both at 0.30.0 or newer;
see §5). There is no limit on how long a body runs; the service has 120 s to send its
status line. An answer the service cuts off after its status reaches the caller as a
broken response — the connection ends without the body's end — never as a short one
that reads as complete. While a body is still being sent, the server counts as busy and
an update waits for it (§2).

| Answer | Meaning |
|---|---|
| the service's own status | it answered; everything below is this server's |
| `401` | no key in `X-Shell-Tunnel-Key`, or one this server does not know |
| `403` | the key holds neither `expose:<name>` nor `expose:*`. With authentication off, instead: a browser made the request for another origin — a link or a redirect from another site into the service included (`origin-not-allowed` / `fetch-site-not-allowed`, [§4](#web-pages-of-other-origins), since 0.34.0) |
| `404` `expose-not-found` | nothing is exposed under that name |
| `502` `expose-upstream-unreachable` | nothing accepted a connection at the service's address within 10 s — it is not running, or not on that port |
| `502` `expose-upstream-bad-answer` | the service closed the connection before answering, or answered with something that is not HTTP/1.1 |
| `504` `expose-upstream-timeout` | the service sent no status line within 120 s |
| `413` | the request body is over the server's 8 MiB ceiling |

Every request is recorded as an `expose` entry (§4): the service's name, method and path
— never the query — the status, the bytes of the answer's body and how long it took.
Neither body is recorded. The entry is written when the answer's body has ended — delivered
or cut off — so it lands just after the response, and its `bytes` are what was actually
sent. An answer still streaming when the server stops
may leave no entry.

**A WebSocket to a service** (a notebook's kernel channel, a model server's realtime
endpoint) works at the same address: `ws://…/x/<name>/…`, with the key in
`X-Shell-Tunnel-Key` on the upgrade request. This server passes the service's own
handshake back — its `101`, the sub-protocol and extensions it accepted — and then
carries the connection's bytes both ways without reading them, so the service's framing,
compression and close behaviour are exactly its own. A service that will not upgrade
answers with its own status, which reaches the caller as the refusal it was (the table
above applies as for any request). The connection is one `expose` entry, written when it
ends, with its `status` `101` and the bytes that crossed it in both directions. It
counts as work while it is open, so an update waits for it (§2).

**A browser's `WebSocket` cannot send `X-Shell-Tunnel-Key`** — the API takes no custom
headers — so a page cannot open one of these directly; a client that can set a header
(a server, a script, a native app, most WebSocket libraries) can.

**Through a relay** the upgrade crosses two more hops, each of which ends the caller's
WebSocket and starts a new one, so two things differ from the direct case: the relay has
already answered `101` when the service answers, so **the sub-protocol the service chose
is not reported back to the caller** (the service still sees the one the caller asked
for), and **no extension is negotiated** — compression off, whatever the caller offered.
Messages and their order are as sent.

Not supported: a key in the path for clients that cannot add a header; `https://`
upstreams. Before 0.33.0 an upgrade was passed on as a plain
request and did not become a WebSocket. A service on loopback
that checks no credential of its own — many do, on the reasoning that only this machine
can reach them — is guarded by this server's key alone once exposed, and the banner says
so.

### 3.5 Checkpoints

A checkpoint saves one folder's tree as it is now, and the folder can be brought back to
it (since 0.37.0). The server owns the folder and the place it is saved to; a caller
decides when. The store's layout is not a supported format to restore from by hand.

```bash
shell-tunnel -k $KEY --preset operator \
  --fs-root /srv \
  --checkpoint-root /srv/work \
  --checkpoint-store /var/lib/shell-tunnel/checkpoints \
  --checkpoint-keep 20 --checkpoint-max-bytes 8000000000
```

The four `--checkpoint-*` flags above go together; there is no default for where the
checkpoints go or how much they may take, and `0` is refused for any limit. Startup
also refuses: a store that overlaps the folder or `--fs-root` (a token holding the file
API could change it), a folder outside `--fs-root`, an `--audit-log` inside the folder,
a store that is a link or belongs to another account, a directory that holds something
else, and a store another running server is using.

| Method | Path | Answer |
|---|---|---|
| `POST` | `/api/v1/checkpoints` — body `{"label":"…"}` (at most 200 characters), or none | `202` and the checkpoint, `state: "creating"` |
| `GET` | `/api/v1/checkpoints` | `{"checkpoints":[…]}`, newest first |
| `GET` | `/api/v1/checkpoints/{id}` | one checkpoint |
| `DELETE` | `/api/v1/checkpoints/{id}` | `204`; content other checkpoints use stays |
| `POST` | `/api/v1/checkpoints/{id}/restore` — body `{"dry_run":true,"paths":["…"],"stop_processes":true}`, each optional | `202` and the checkpoint, `state: "restoring"` |

The last needs the `checkpoint.restore` capability, the others `checkpoint`. Creating and
restoring answer at once because a large folder takes longer than a relayed request may
wait; poll the checkpoint until its
`state` is `ready` or `failed`. Poll about once a second or slower: a request made
directly to the server counts against its rate limit, 100 a minute by default (§4).

```bash
curl -s -X POST -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"label":"before the upgrade"}' \
  http://127.0.0.1:3000/api/v1/checkpoints
# {"id":"cp-6f1c0d9a2b7e4c31","state":"creating","kind":"explicit","label":"before the upgrade",
#  "created_at":1796083200000,"files":0,"bytes":0,"skipped":[]}

curl -s -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:3000/api/v1/checkpoints/cp-6f1c0d9a2b7e4c31
# {"id":"cp-6f1c0d9a2b7e4c31","state":"ready",…,"files":1204,"bytes":52428800,
#  "skipped":[{"path":"cache/big.iso","reason":"too_large"}]}
```

`created_at` is Unix milliseconds. `files` and `bytes` count what is saved — while
`creating`, saved so far.

**What is not saved is listed**, never left out in silence:

| `reason` | The path |
|---|---|
| `too_large` | is larger than `--checkpoint-max-file-bytes` (by default, the store's own limit) |
| `unstable` | kept changing while it was read, or was replaced by a link while the folder was being gone through |
| `unreadable` | could not be opened or listed. For a directory, nothing under it is saved |
| `unsupported` | is not a file, directory or link (a pipe, a socket, a device) |
| `not_utf8` | has a name, or a link target, that is not valid Unicode |
| `upload_staging` | is the `.shell-tunnel-uploads` folder of uploads in progress |
| `foreign_hard_link` | Unix: has a second name elsewhere and belongs to someone other than the folder's owner |

**Going back.** A restore makes the folder what the checkpoint has: it writes what differs
or is missing, and **removes what the checkpoint does not have**. It saves the folder
first, as a checkpoint of its own with `kind: "auto"`, and changes nothing if that fails.
Restoring that one undoes the restore. Ask with `dry_run` first to see what would change:
that goes through the folder and compares it, changing neither the folder nor the store.
It does not say whether the store has room for the checkpoint a restore takes first.

`paths` limits either to those entries and what is under them, written as a checkpoint
lists them: relative to the folder, `/` between names. Poll the checkpoint, which needs
`checkpoint`; when its `state` is `ready` again, `restore` holds the result:

```bash
curl -s -X POST -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"dry_run":true}' \
  http://127.0.0.1:3000/api/v1/checkpoints/cp-6f1c0d9a2b7e4c31/restore

# The same without dry_run restores:
curl -s -X POST -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:3000/api/v1/checkpoints/cp-6f1c0d9a2b7e4c31/restore

curl -s -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:3000/api/v1/checkpoints/cp-6f1c0d9a2b7e4c31
# {"id":"cp-6f1c0d9a2b7e4c31","state":"ready",…,"restore":{"outcome":"completed",
#  "dry_run":false,"auto_checkpoint_id":"cp-91d2e07c5a3b8f46","written":12,"removed":3,
#  "kept":[{"path":"cache/big.iso","reason":"cannot_be_saved"}],"failed":[]}}
```

`written` and `removed` count files, directories and links; one that changes kind is in
both. A file differs when its content does or who may open it: on Unix its permissions
(and for a server running as root, its owner or group), on Windows its own access list. A
modification time alone is no difference, and is not brought back. A dry run's result is
kept until the next one for that checkpoint or until the server stops; a restore's
outlasts a restart. `kept` is what is left as it is:

| `reason` | The path |
|---|---|
| `cannot_be_saved` | is there now, and a checkpoint could not hold it, so changing it could not be undone. For a directory, this goes for all it holds |
| `not_in_checkpoint` | is in the checkpoint's `skipped`: it was there and was not saved, whether or not it is there now |
| `holds_kept` | is a directory with something kept in it |
| `parent_not_a_directory` | should be in a directory, where there now is something else that `paths` does not include |
| `link_privilege` | Windows: is or should be a symbolic link, which the server's account may not make. Looked at when the server starts; junctions are not affected |
| `belongs_to_another` | (since 0.37.2) is a directory that belongs to someone else than when it was saved, and not to the server's account, which cannot give it back: they could open what is put into it. This goes for all it holds. Remove the directory and restore again |

`outcome` is `completed` when all the rest is as the checkpoint has it, and `failed` when
something is not. `message` says why when nothing was changed at all; otherwise `failed`
lists the paths, and everything else was still done:

| `reason` | The path |
|---|---|
| `damaged` | has content the store no longer holds whole. Looked for first: if any is, nothing is changed |
| `changed` | is no longer what was saved first, so there is no copy of it. Each file is read once more before it is replaced or removed |
| `in_use` | is open in another program |
| `denied` | may not be changed by the server's account |
| `not_empty` | is a directory with something in it that was not removed |
| `io` | could not be read or written for another reason |

`outcome` is `interrupted` when the server stopped, or failed, in the middle: the folder
may be partly changed and the counts say nothing. Restore `auto_checkpoint_id` to undo
it, or the same checkpoint again to finish it.

**Nothing else runs meanwhile.** A restore starts only when this server is doing nothing
else that could write to the folder: no other request being answered (an open WebSocket
counts), no command in a session, no upload left unfinished, no background process. It
waits two seconds for that, then answers `409 not-quiescent` with how many of each there
are in `busy`. `stop_processes` ends the background processes (§3) instead, once nothing
else is in the way; a token needs `exec` as well to send it, and gets `403
missing-capability` without. While the folder changes, everything but `/health`, `GET /api/v1` and
reading checkpoints answers `503 restoring`.

What this server did not start, or no longer keeps track of, it cannot hold off: another
program, or a process a command left behind (§3), can write to the folder during a
restore and after it. On Windows a file that was checked cannot be written to until it
is replaced or removed; on Unix there is a moment between the two in which a write would
be lost.

A restored file is a new file: it belongs to the server's account — on Unix, where that is
root, to the user and group it had when it was saved — and it no longer shares its content
with other names it had. A server running as root also gives back a file or directory that
belongs to someone else by now; any other server leaves such a directory alone with all
it holds (`belongs_to_another`) and such a file's owner as it is, and gives a
file it writes the group it had only if its account is in that group. Where the group is
not the one that was saved, the group gets no more than everyone else has. A checkpoint
0.37.0 took does not say whose anything was: what is written from it belongs to the
server's account. With `paths`, the directories above what you name are left as they are,
so check who can get into those first.

On Windows a file or directory gets back the access list it had of its own, before
anything is put into it, and takes from its directory what that gives now. A replaced file
keeps its read-only, hidden and system attributes and its creation time, but not alternate
data streams, compression or encryption. From a checkpoint 0.37.0 took, a file that is
missing gets only what its directory gives.

**Windows: who owned something is not given back.** What is restored belongs to the server's
account. An owner can always change who has access, so a directory that has become someone
else's is left alone with all it holds (`belongs_to_another`). A checkpoint from before
0.37.2 does not say whose a directory was: do not restore one in a folder in which someone
could have put a directory of their own in place of one they may not enter.

A directory whose access cannot be set gets nothing put into it: it and what belongs in it
are in `failed`. One whose access list the server's account may not read is not saved, and
is in `skipped` as `unreadable`.

Links are recorded as links and not followed. Consistency is per file, not one instant
of the whole folder: a caller that needs an instant stops its processes first. Of
permissions, the Unix read, write and execute bits, owner and group are recorded, and on
Windows the access list; the Windows owner, Unix access control lists, extended attributes
and Windows file attributes are not.

**Failure.** A checkpoint that ends `failed` carries `failure: {"reason","message"}`:
`store_full` (it does not fit), `interrupted` (the server stopped before it finished),
`io`, or `unreadable_record` (written by a version this one cannot read, or damaged;
while such a record exists nothing is removed from the store, and deleting it lifts
that).

**Limits.** Past `--checkpoint-keep` the oldest go, failed ones first. To make room
within `--checkpoint-max-bytes`, older checkpoints are removed — never the most recent
one a caller asked for, and none at all when removing every other one would not be
enough; the new checkpoint then fails with `store_full`. Content is stored once however
many files or checkpoints hold it. The checkpoint a restore goes back to is never removed
to make room for the one it takes first, so after a restore there can be more than
`--checkpoint-keep` until the next one is taken. The byte limit counts file content, not the records.

**One job at a time.** While a checkpoint is being saved or removed, or a dry run compares
one, another `POST` or `DELETE` answers `409 checkpoint-busy`; while one is being restored,
`503 restoring`. A device following its relay's version does not update while any of these
runs.

**Who can read the store.** It holds copies of the folder's files. The server makes it
readable by its own account only (Unix), or by its account, the system and
administrators (Windows), and refuses one owned by someone else. Put it where only the
server's account can create or rename things: an account that can replace the store
directory, or a directory above it, is not guarded against. A command run through
`exec` runs as the server's account and can remove the store — a checkpoint protects
against accidents, not against a process that sets out to destroy it. Without
`--fs-root` the file API reaches the store too.

`GET /api/v1` reports `checkpoints`: `{"enabled": false}` when the flags are absent.
With them, a token holding `checkpoint` is told `enabled`, `root`, `store`, `limits`
(`keep`, `max_bytes`, `max_file_bytes`) and `usage` (`checkpoints`, `bytes`); any other
valid token is told `{"enabled": true}` and no more. With authentication off everything
is told. A server without the flags answers these
requests with `501 checkpoints-not-enabled`; a server older than the feature answers
`404` and has no `checkpoints` section.

## 4. Authentication and capabilities

Opaque bearer tokens in `Authorization: Bearer <token>`. `/health` never
requires one. Authentication is off by default and on whenever the server is
reachable from other machines — a tunnel, a relay, or a non-loopback bind; see
[§2](#2-running-it).

Each token carries a set of capabilities; each route declares the one it needs:

| Capability | Grants |
|---|---|
| `exec` | run commands (HTTP and WebSocket), and start, read, feed, signal and end background processes (§3.3) |
| `session.read` | list and inspect sessions |
| `session.manage` | create and delete sessions |
| `fs.read` | `list`, `stat`, read/download a file |
| `fs.write` | delete a file or a directory tree, make a directory, move an entry, write a small file in one request, and the whole upload-session lifecycle (including reading a session's own resume point) |
| `checkpoint` | save the configured folder, and list, read and remove checkpoints ([§3.5](#35-checkpoints)) |
| `checkpoint.restore` | bring the configured folder back to a checkpoint, which replaces and removes files in it, or ask what that would change ([§3.5](#35-checkpoints)) |
| `action:<id>` | run the named action `<id>` ([§3.2](#32-named-actions)), and nothing else |
| `action:*` | run every named action this server defines |
| `expose:<name>` | reach the service exposed as `<name>` ([§3.4](#34-exposed-services)), and nothing else |
| `expose:*` | reach every service this server exposes |
| `*` | everything |

Missing or unknown token → **401**. Valid token without the capability → **403**
(empty body; the reason is in the server's debug log).

Presets are a convenience, not a wire contract:

| Preset | Capabilities |
|---|---|
| `operator` | `exec`, `session.read`, `session.manage`, `fs.read`, `fs.write`, `checkpoint` and `checkpoint.restore` (since 0.37.0), `action:*` — not `expose:*` |
| `file-write` | `fs.read`, `fs.write` — no `exec` |
| `file-read` | `fs.read` — no `exec` |
| `full-control` | `*` |

The cut line is `exec`. A token holding it reaches every file this process can,
so withholding the file API from it confines nothing — which is why `operator`
carries `fs.*`, and `action:*` for the same reason. The `file-*` presets carry no `exec`, and there a `--fs-root`
jail is a real boundary rather than a slow path. `expose:*` is the one capability
`operator` does not carry, since 0.32.0: exposing a service opens a door, and a key
scoped before the service was exposed does not walk through it unless it is granted by
name. The banner names what `operator` withholds.

`read-only` was removed in 0.14.0: it granted only `session.read`, so it could
not read a file despite its name. Use `file-read` to read files, or
`--capabilities session.read` for the old set.

**A `file-*` preset is only meaningfully confined when paired with `--fs-root`.**
Without it, a `file-read` token on a reachable server reads every file the
process can — there is no `exec` to make that moot, only the fact that nobody
narrowed the file API. This hazard was always reachable with
`--capabilities fs.read`; a friendly preset name just makes it far easier to
reach by accident. Pair the preset with `--fs-root` whenever the token is meant
to stay inside one directory:

```bash
shell-tunnel -k readonly-key --preset file-read --fs-root /srv/deploy
shell-tunnel -k ci-key --capabilities exec,session.read
shell-tunnel --fs-root /srv/deploy -k deploy-key --preset file-write
```

Passing `--capabilities` or `--preset` turns authentication on, since a scope
with auth off would be silently meaningless. `--no-auth` still overrides, except
on a reachable server (tunnel, relay, or non-loopback bind), where it is
refused. A key issued without either is full-control unless the server is
reachable, in which case it is `operator`; either way existing setups never
start failing with 403.

### Keys with their own scope

Every key given with `-k`, `SHELL_TUNNEL_API_KEY` or `security.auth.api_keys` shares one
scope — whatever `--preset`/`--capabilities` (or their config keys) say. To hold keys
with *different* scopes on one server — a person's `operator` key beside a service's
`action:*` key, say — list them in the config file under `security.auth.tokens`, each
with its own:

```json
{
  "security": {
    "auth": {
      "api_keys": ["<person's key>"],
      "preset": "operator",
      "tokens": [
        { "key": "<service's key>", "label": "central", "capabilities": ["action:*"] },
        { "key": "<deploy key>", "label": "deploy", "preset": "file-write" }
      ]
    }
  }
}
```

- **Each entry must name a scope** — `preset`, `capabilities`, or both (unioned, as for
  the shared scope). An entry with neither is refused at startup rather than given the
  shared default: that default is for keys nobody scoped.
- **The shared scope never touches them.** `--preset`/`--capabilities` replace the
  shared scope only, and the reachable-server promotion to `operator` applies to the
  shared keys only.
- **`label`** (default `token-<n>`) is what the audit trail records as the caller's
  `identity.label`, so the trail says which key ran what.
- An entry turns authentication on, and no key is generated beside it. `--no-auth`
  still overrides — except on a reachable server, where it is refused as always.
- On a reachable server the banner names each key's scope on its own line
  (`token 'central': `action:*``) instead of the single "tokens are scoped to …" line,
  which would then be false of every key that does not hold that scope.

There is no flag for these: a scoped key is a secret, and the config file — readable by
whoever you allow — is where it belongs.

### Web pages of other origins

A browser on the same machine can send requests to a loopback server on a page's
behalf, and it does not ask first before opening a WebSocket, sending some POSTs, or
making the GET behind an image, a frame or a link. **With authentication off, two
kinds of request are refused with `403`** (since 0.34.0):

- one whose `Origin` header is not the server's own — the same name and port as the
  request's `Host`;
- one whose `Sec-Fetch-Site` header says it comes from elsewhere (`cross-site` or
  `same-site`). A browser sends this, and often no `Origin`, on the GET behind an
  image or a link; a link on another site pointing at this server is refused too.
  Typing the address or using a bookmark is not.

`curl`, SDKs and other programs that send neither header are not affected. A browser
that sends neither on a GET is not covered. Before 0.34.0 there was no such check:
**on an earlier version, run with `--require-auth` (or `-k`)**.

With authentication on there is no such check: the key decides, and a page of another
origin cannot attach it without the browser asking permission, which is refused.
`--cors-allow-any` turns the check off together with the rest of that protection. A
browser interface served from another origin that relied on an unauthenticated server
needs one of the two. So does one behind a reverse proxy that rewrites `Host` in front
of such a server: the page's `Origin` names the proxy and no longer matches.

### Host checking

A loopback-bound server answers only to `localhost`, `127.0.0.1`, and `::1`. A page
can have its own name resolved to `127.0.0.1` (DNS rebinding), which makes the
request same-origin, but the `Host` header still carries the attacker's name.
Anything else is refused with a message naming the host and the `--allow-host` that
would permit it.

The check applies only where that threat exists. A server bound to a public
address, or published through a tunnel or relay, is deliberately reachable under
a name shell-tunnel may not know, so checking there would refuse legitimate
traffic instead.

**So `--allow-host` does nothing on such a server, and the startup banner now
says so** rather than accepting the flag in silence. It is not access control —
withholding a name from the list does not keep anyone out, since a caller
holding the token reaches the server under whatever name the tunnel or relay
publishes. Narrow what a token can do with `--capabilities` or `--preset`.

### Audit trail

`--audit-log <file>` appends one JSON object per line for an execution that
reaches its result, for every request the authentication layer refuses, and for
the file operations listed in the `kind` table below. **That table is the whole
list** — an outcome absent from it leaves no entry. Four gaps are worth naming
rather than leaving to be discovered.

**A command whose caller hangs up may not be recorded, and it did run.** The
entry is written where the result is handled, so anything that stops the handler
reaching that point takes the entry with it — while the command itself carries
on to its end or its timeout (§3). Which callers this reaches is not uniform,
and the difference is worth having before an incident rather than during one:

- **Reached directly, a disconnect loses the entry.** Measured: one `/execute`
  that completed wrote its entry, and an identical one abandoned after a second
  left the trail unchanged twelve seconds later, well past when the command had
  finished.
- **Reached through a relay, the same disconnect loses nothing.** The device
  never learns the caller left (§3), so the handler runs to the end and writes
  the entry — measured over a relay, `exit_code: 0` and a `duration_ms` covering
  the whole command, for a caller that had been gone for nine seconds.
- **Over a session WebSocket the entry waits for delivery**, not for the
  command. A consumer that stops reading leaves the command recorded nowhere
  until it comes back — measured, nothing in the trail 20 seconds after a
  3-second command, and the entry present within half a second of the consumer
  resuming. One that never comes back never produces it.

So "no entry" and "never ran" look the same in the trail, and on the direct path
that is a gap you cannot close from the outside. It is narrower than it was
described as being through 0.21.0, when this said flatly that such a command is
not recorded: that sentence was measured on one path and was false on the other.

**Only reading that carries file content is recorded.** A `GET` of `.../fs/file` that returns
content — the whole file or a `Range` of it — writes an `fs.read` entry naming the file and how many
bytes the response carried (`status` `206` marks a range). It is written when the content has been
read, before it is sent, so a caller that hangs up on the way still left it. Nothing else that reads
is recorded, and each of these is deliberate: `list` and `stat` return metadata, and a tool walking a
tree would fill the trail with its own traffic and rotate real history out of it; a `HEAD` reads no
content; a request that is refused or cannot be satisfied — a path that does not resolve, a range past
the end of the file — carries nothing out. What is left is still a gap with wide reach: on a server
started without `--fs-root`, a token holding `fs.read` can list every directory the process can reach
and the trail stays empty for it — what it then downloads shows up, where it looked does not. Before
0.33.0 no read was recorded at all.

A command refused for one of the four reasons in §3 (empty, more than one line on
Windows, a NUL, an unusable `working_dir`) writes nothing: nothing ran.

A request whose *path* does not resolve — missing, malformed, or escaping
`--fs-root` — is turned away by machinery shared with `list`, `stat`, and
`download`, and writes nothing on any of those routes.

A request turned away **before any handler runs** writes nothing either, and
that is more than the one case this paragraph used to name. Each of these was
sent to a running server with a valid token and left the trail empty:

| Refusal | Status |
|---|---|
| a body carrying a field this server does not recognise (§3) | `422` |
| a query string carrying one | `400` |
| a malformed JSON body | `400` |
| a path parameter that does not parse | `400` |
| a body over a **route's** size limit — 2 MiB by default, `chunk_size` on a chunk `PATCH` | `413` |

The **server's own 8 MiB ceiling is the exception**, and only since 0.24.0: that
guard sits outside authentication, so a request it turns away never reaches the
layer that would have recorded it — before the guard existed the same request was
a `401` and left a line. It records `denied` with `reason: body-over-ceiling`
itself rather than shrinking what the trail covers while this section went on
saying the same words (§10, §8).

A caller probing `?dryRun=true` against `DELETE .../fs/file` therefore leaves no
trace of having tried — though it also changes nothing, which is the point of
the refusal. Requests the authentication layer turns away first are unaffected:
those are recorded as `denied`, including when the request would also have
failed to parse.

A `denied` entry names the path that was refused, and an unmatched path is
recorded as the caller sent it rather than as a router template — that is the
only description of a probe that exists. Such a path is truncated past 256
bytes, with ` (truncated)` appended; the marker starts with a space, which a
request path cannot contain, so it cannot be forged by a caller who ends a short
path with the same text.

Off on a loopback bind with no tunnel or relay — creating a file
nobody asked for is its own kind of surprise there. A server reachable from
other machines writes one by default, at `shell-tunnel-audit.jsonl` in the
working directory, unless `--audit-log` names another path; see
[§2](#2-running-it).

If `--fs-root` is also given, the audit log — named or defaulted — may not
resolve inside it: startup is refused rather than allowed, since an `fs.write`
token could otherwise delete or overwrite the trail recording its own actions.
This can catch a reachable server that named no `--audit-log`: its default path
lives in the working directory, and if `--fs-root` covers the working directory
too, startup refuses over a file nobody explicitly asked for. Point
`--audit-log` at a directory outside the fs root, or point `--fs-root`
somewhere that excludes the working directory.

```bash
shell-tunnel --tunnel --preset operator --audit-log /var/log/shell-tunnel.jsonl
```

```json
{"at_ms":1784646769697,"kind":"execute","identity":{"token_id":"tok_78c6b1db17d3","label":"configured"},
 "client":"203.0.113.7:51000","route":"POST /api/v1/execute","command":"echo audited","exit_code":0,"timed_out":false,"duration_ms":170}
{"at_ms":1784646769917,"kind":"denied","client":"203.0.113.7:51002","route":"POST /api/v1/execute","status":401,"reason":"invalid-token"}
{"at_ms":1784646795525,"kind":"denied","identity":{"token_id":"tok_99b8787ac16b","label":"configured"},
 "client":"203.0.113.7:51004","route":"POST /api/v1/execute","status":403,"reason":"missing-capability:exec"}
```

Logs go to stderr and this banner-style output to stdout, so
`shell-tunnel --tunnel | grep "Public URL"` works. Log lines carry no ANSI
escapes: colour is off unconditionally rather than detected, so nothing depends
on where the stream ends up. `--log-file` writes the same lines to a file as well
([§2](#2-running-it)).

Read it with `tail -f` or `jq`; entries are appended and never rewritten, and
each is flushed as it happens so a crash does not take the last ones with it.
Executions over WebSocket are recorded the same way — a trail that only saw the
REST path would miss whichever caller preferred streaming.

`--audit-max-bytes <N>` rotates the file to `<file>.1` once it passes that size,
keeping one generation. **The default is 67108864 (64 MiB), so a trail bounds
itself at 128 MiB on disk** — it was unbounded before 0.21.0, and one line per
execution accumulating forever fills the disk the trail was meant to protect.
That is a different way to take a server down than running out of memory, and it
is self-defeating: a trail that fills the disk stops recording.

At the size an entry actually is — around 200 bytes, more when a long command
line is recorded — the default retains on the order of 670,000 entries across
the two files. **`--audit-max-bytes 0` never rotates**, which is the pre-0.21.0
behaviour for an operator who would rather keep everything and manage the size
themselves. Zero does not mean "rotate at zero bytes"; that would keep nothing.

**The token is never written.** Entries carry a `token_id` assigned at
registration and the token's label, which identify a caller across a run without
putting a credential in a file that tends to be kept and copied. That id is
per-process: tokens are not persisted, so neither is it.

**`client` is the caller's address.** For a request that reached this server
directly it is the TCP peer. For one that came through a relay it is the address
the *relay* saw the caller at — the relay sends it, and a device believes it only
on a request that also carries that device's own relay marker; over any other
connection a caller's claim about its own address is discarded, so it cannot put
a false one in the trail. Behind a reverse proxy in front of the relay that
address is the proxy's, unless the relay was started with `--trusted-proxy` (§5);
it then has no port where the proxy gave none (an older device writes port `0`).
A request that
came over a direct-connect socket shows the loopback address of the local proxy,
as the device's rate limiter does (§5). `client` is on every event that names an
authenticated caller and on `denied` events. It is absent from events no request
caused (`update.*`, a background process ending) and from a server running with
authentication off, which is loopback-only and records no caller at all.

**Commands are written in full**, which is the substance of the trail — "someone
called `/execute`" says almost nothing. A command that embeds a secret therefore
puts that secret in the log; that is the trade an audit trail makes.

Command *content* is not filtered: a token holding `exec` can run any command. The
capability token is the access control — withhold `exec` to deny execution.

**Event kinds.** `kind` is one of:

| `kind` | Recorded when | Notable fields |
|---|---|---|
| `execute` | a command ran | `command`, `exit_code`, `timed_out`, `duration_ms`, `session_id` (if not one-shot), `output_bytes` (**only** when the output was capped — see below), `bytes` (**only** when the request carried `stdin`: how much its stdin accepted — never the input itself) |
| `denied` | a request was refused by the host check (`--allow-host`, §4), by the check on web pages of other origins (§4), by the authentication layer, by the server's own body ceiling, or by the actions route before anything ran | `status`, `reason` (`host-not-allowed:<host>` — the `Host` the request named, bounded to 64 characters, at most one entry a minute with `(N more like it since the last report)` appended, because this refusal costs a caller nothing and an entry each would let it fill the trail; `origin-not-allowed:<origin>` and `fetch-site-not-allowed:<site>` — bounded and counted the same way; `missing-token`, `invalid-token`, `body-over-ceiling`, `missing-capability:action:<id>`, `missing-capability:expose:<name>`, `unknown-action:<id>`, `invalid-param:<name>`, `malformed-body`, …) |
| `expose` | a request for an exposed service was answered, or could not be ([§3.4](#34-exposed-services)) | `expose` (the name), `route` (method and path, never the query), `status` (the service's, or this server's `404`/`502`/`504`), `bytes` (of the answer's body as delivered), `duration_ms` (until the body ended) |
| `action` | a named action ran | `action`, `params` (the values as accepted — each one the definition allowed), `command` (the argv that ran, rendered), `exit_code`, `timed_out`, `duration_ms`, `output_bytes` (as for `execute`) |
| `fs.read` | a file's content was returned by `GET …/fs/file` — the whole file or a `Range` of it | `file` (the canonical path that was read), `bytes` (what the response carried), `status` (`200` whole, `206` range) |
| `fs.delete` | a file removed, or a whole directory tree removed cleanly | `file`; `bytes`/`entries` (a count) only for a tree removal — a single entry carries neither |
| `fs.delete.dry_run` | a preview that enumerated everything — nothing changed on disk | `file`, `bytes`; `entries` (a count) only when previewing a tree |
| `fs.delete.preview_incomplete` | a preview that hit an enumeration failure — nothing changed on disk | `file`, `bytes`, `entries` (a count — a lower bound here: an entry that could not be enumerated was never counted) |
| `fs.delete.partial` | a directory removal where some entries survived | `file`, `bytes`, `entries` (a count — not a lower bound: an entry whose removal itself failed is still counted, so this is what was attempted, not what actually disappeared) |
| `fs.delete.refused` | a removal the server turned away before touching the disk | `file`, `status`, `reason` (`recursive-required`, `staging-in-tree`, or `reserved-path` — the same code the HTTP body carries) |
| `fs.delete.failed` | a removal that was attempted and the filesystem refused | `file`, `status`, `reason` (the underlying error) |
| `fs.mkdir` | a directory created (not recorded when `parents=true` found it already there) | `file` |
| `fs.mkdir.refused` | a directory the server would not create | `file`, `status`, `reason` (`exists`, `exists-not-directory`, `reserved-path`) |
| `fs.mkdir.failed` | a creation the filesystem refused | `file`, `status`, `reason` (the underlying error) |
| `fs.move` | an entry moved | `file` (where it was), `target` (where it is now) |
| `fs.move.refused` | a move the server turned away before touching the disk, or one across filesystems | `file`, `target`, `status`, `reason` (`reserved-path`, `destination-exists`, `destination-is-directory`, `destination-busy`, `staging-in-tree`, `cross-device`, `bad-path` for a directory into itself) |
| `fs.move.failed` | a move the filesystem refused | `file`, `target`, `status`, `reason` (the underlying error) |
| `fs.write` | a file written by `PUT` | `file`, `bytes` |
| `fs.write.refused` | a `PUT` the server turned away | `file`, `status`, `reason` (`reserved-path`, `body-too-large`, `destination-exists`, `destination-is-directory`, `destination-busy`) |
| `fs.write.failed` | a write the filesystem refused | `file`, `status`, `reason` (the underlying error) |
| `process.start` | a background process started (§3.3) | `process_id`, `command`, identity |
| `process.exit` | a background process ended on its own or by a signal (one that `DELETE` or a server stop ends is recorded as `process.delete` instead) | `process_id`, `exit_code` (absent when a signal ended it on Linux or macOS), `duration_ms`, `bytes` (stdout and stderr together) |
| `process.stdin` | bytes written to a background process's stdin | `process_id`, `bytes` — never what was written |
| `process.signal` | a signal sent, or a process ended by a restore with `stop_processes`, under that restore's `route` | `process_id`, `reason` (`terminate`, `kill`, `interrupt`) |
| `checkpoint.create` | a checkpoint finished, saved or failed (§3.5) — including the one a restore takes first, under the restore's `route` | `checkpoint_id`, `duration_ms`; `entries` (files saved) and `bytes` when it is ready; `reason` (`io`, `interrupted`) when it failed |
| `checkpoint.create.refused` | a checkpoint was not taken: another job was running, its label was too long, or it did not fit | `status` and `reason` (`checkpoint-busy`, `label-too-long`, `checkpoint-failed`) for the refused request; `checkpoint_id` and `reason` (`store-full`) for one that did not fit |
| `checkpoint.delete` | a checkpoint was removed on request. Removal to stay within the limits writes nothing, and neither does listing or reading checkpoints | `checkpoint_id` |
| `checkpoint.delete.refused` | a removal was refused | `status`, `reason` (`checkpoint-busy`, `checkpoint-not-found`, `bad-id`, `checkpoint-failed`), `checkpoint_id` (not for `bad-id`) |
| `checkpoint.restore.started` | a restore that is not a dry run was accepted. One that was cut short has this and no `checkpoint.restore` | `checkpoint_id` |
| `checkpoint.restore` | a restore, or a dry run, ended (§3.5) | `checkpoint_id`, `dry_run`, `written`, `removed`, `duration_ms`; `reason` when its outcome is `failed`: `damaged`, `not-started` (nothing was changed, or the folder could not be compared) or `incomplete` |
| `checkpoint.restore.refused` | a restore was refused. A body that does not parse writes nothing | `status`, `reason` (`checkpoint-busy`, `not-quiescent`, `checkpoint-not-ready`, `checkpoint-not-found`, `checkpoint-of-another-folder`, `bad-id`, `bad-path`, `no-such-path`, `checkpoint-failed`), `checkpoint_id` unless it was not an id |
| `process.delete` | a handle removed | `process_id`, `reason` (`ended` when its process was still running and was ended, `removed` when it had exited, `server-stopping` for each process a server stop ends) |
| `upload.start` | a session opened | `file` (destination), `bytes` (declared size), `upload_id` |
| `upload.refused` | a session the server declined to open | `file`, `status`, `reason` (`destination-busy`, `destination-is-directory`, `reserved-path`, `bad-digest`, `too-many-uploads`, `io-error` — the same code the HTTP body carries). No `upload_id`: no session was opened to name |
| `upload.complete` | the digest verified and the file was published | `file`, `bytes`, `digest_ok: true`, `upload_id` |
| `upload.rejected` | the digest did not match at `complete` | `file`, `digest_ok: false`, `upload_id` |
| `upload.failed` | `complete` failed for a reason other than the digest | `file`, `bytes`, `status`, `reason`, `upload_id` |
| `upload.cancel` | a session was cancelled before completing | `file`, `bytes`, `upload_id` |
| `upload.expired` | an idle session was swept automatically after an hour | `file`, `bytes`, `upload_id` |
| `session.expired` | a shell session was swept automatically after an hour idle | `session_id` (no `file` or `command` — a swept session is named by nothing else, and what it last ran is already in its own `execute` entries) |
| `upload.orphaned` | a staging file from a previous run was found and removed at startup | `bytes`, `upload_id` (no `file` — its destination lived only in the session a restart already discarded) |
| `update.available` | the relay runs a newer version than this device and the device will follow it ([Following the relay's version](#following-the-relays-version)) — once per version per process | `from_version`, `to_version` |
| `update.waiting` | a running background process (§3.3) is holding off an update it found — recorded once per attempt, so a device that stays on its old version says why | `from_version`, `to_version`, `reason` (`processes-running`) |
| `update.applying` | the device was idle, latched itself shut, and is about to swap its binary | `from_version`, `to_version` |
| `update.applied` | the new binary attached to the relay within its probation | `from_version`, `to_version` |
| `update.rolled-back` | the new binary did not prove itself and the previous one was put back | `from_version`, `to_version`, `reason` |
| `update.failed` | following a version stopped before any swap — a release not published yet (recorded once per version), a download, checksum, signature or trial-run failure, or a swap the filesystem refused | `from_version`, `to_version`, `reason` (`not-yet-released`, `checksum: …`, `signature: …`, `trial run: …`, `download: …`, `swap: …`) |

`output_bytes` appears on an `execute` entry **only when the output was capped**, and
carries what the command produced rather than what the response returned (§3). Its
presence is the signal — an entry without it describes a response that carried
everything — so a truncated result stays distinguishable from a command that simply
printed little, which is a question the response itself cannot answer once it is gone.
Streaming (`WS …/ws`) executions never carry it: the cap governs the collected result,
not the socket, so there is nothing about that delivery to flag. What a consumer that
keeps reading receives is every chunk; one that stops reading while its command runs
on can miss chunks produced after that command's timeout has passed — measured at
2 KB of 1 MB — because the stream stops waiting on it at that point rather than
letting a stalled reader hold the command past its deadline. `total_bytes` on the
result still counts everything the command produced, which is how a consumer tells
the two apart.

`upload.refused` covers every refusal `POST .../fs/uploads` returns **once the
destination has resolved**. One case is deliberately outside it: a path that does not
resolve at all leaves no entry, because there is no destination to name and the raw
string the caller spelled is not the canonical `file` every other `upload.*` entry
carries. `DELETE .../fs/file` draws the same line. Stated as those two cases rather
than as "every refusal is recorded" — a universal about this trail has been wrong here
before, and the cost of an omission is smaller than the cost of a false assurance.

The refusal worth watching for is `too-many-uploads`. The concurrent-session cap is a
capability boundary, not a disk-quota convenience: it stops a token holding nothing but
`fs.write` from exhausting the process's file descriptors and degrading `execute` and
session routes that token has no capability over at all. Before this kind existed that
boundary fired in complete silence.

The `fs.delete*` kinds carry the outcome in the kind itself rather than in a field
on one shared kind — the same convention the `upload.*` kinds already use. It is what
makes the trail greppable for the one case worth finding on its own: matching `kind`
exactly against `fs.delete` (`jq 'select(.kind == "fs.delete")'`, say) silently misses
every `fs.delete.partial`, which is precisely the removal that did not fully succeed. The
split between `fs.delete.dry_run` and `fs.delete.preview_incomplete` exists for the same
reason: a preview that could not enumerate everything reports the same HTTP `error` and
status as a real partial removal, and needs its own kind so it isn't mistaken for one —
nothing was removed either way, but a plain `fs.delete.dry_run` promises an exact count
that an incomplete one cannot back up.

`fs.delete.refused` and `fs.delete.failed` stop there rather than splitting further: the
kinds above are separate because the *accuracy of their counts* differs, and neither of
these carries counts at all — `reason` distinguishes them, and a kind per reason would
widen the grep surface without telling an operator anything the field does not. The two
are separate from each other because they answer different questions: a refusal means the
server said no and the disk was never touched, while a failure means the removal was
attempted and the filesystem turned it down.

---

## 5. Self-hosted relay

The relay removes the third-party service from the path. Devices dial **out** to
it, so they need no inbound port; only the relay does.

```
device (NAT) ──outbound──▶ relay (public) ◀──outbound── caller (NAT)
```

### Running the relay

```bash
shell-tunnel relay -H 0.0.0.0 -p 8443 --enroll-token <secret>
```

Give no enrolment token (`--enroll-token-file`, `SHELL_TUNNEL_ENROLL_TOKEN` or
`--enroll-token`) and one is generated and printed. `-H`/`-p` set the bind
address, as everywhere else. Terminate TLS in front of it — one line of Caddy is
enough:

```
relay.example.com { reverse_proxy 127.0.0.1:8443 }
```

The relay derives the URL it advertises from each connection's `Host`,
`X-Forwarded-Host` and `X-Forwarded-Proto` headers.
`--public-base https://relay.example.com` pins a canonical one.

**Tell the relay about the proxy.** Every connection then comes from the proxy's
address, and the relay takes it for everybody's: all callers and devices share one
rate-limit budget, so one of them guessing can shut the others out; the status page
and a device's audit trail show the proxy; and `connect`'s direct socket to a device
(below) cannot succeed. `--trusted-proxy` (not in 0.39.0 and earlier) names the
address the proxy connects from, and the relay then takes a caller's address from
the `X-Forwarded-For` the proxy sends:

```
shell-tunnel relay -H 127.0.0.1 -p 8443 --trusted-proxy 127.0.0.1
```

- The header is read from its right-hand end, and only past addresses that are
  trusted; on a connection from anywhere else it is ignored. Repeat the flag for
  each proxy in a chain.
- **The proxy has to write the header itself**, adding to it or replacing it. One
  that passes on what a caller sent lets every caller choose an address.
- **Whatever can connect from a trusted address can name any caller.** For
  `127.0.0.1` that is every process on the relay's machine, the commands of a
  device that runs there included.
- A proxy that sends the port too (`203.0.113.9:51000`, `[2001:db8::9]:51000`)
  leaves the direct socket possible. Without the port the relay declines it at once,
  and those requests take the relay path. nginx's `$remote_addr:$remote_port` is
  right for IPv4 only: it puts no brackets around an IPv6 address, and the relay then
  reads another address or none. Where callers come over IPv6, send `$remote_addr`.
- A proxy that only passes TLS on, without opening it, has no header to write. The
  one that opens it has to learn the address from the first, by PROXY protocol for
  example. The relay itself does not read PROXY protocol.

### TLS without a proxy

A relay can terminate TLS itself, which is the difference between tokens
travelling in clear and not:

```bash
# With a certificate you already have
shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-cert fullchain.pem --tls-key key.pem

# Or generate one, no openssl needed. --public-base names the advertised host;
# the URL uses this relay's port (name a port only when a proxy remaps it). With
# fingerprint pinning (below) --public-base is optional.
shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-self-signed --public-base https://relay.example.com
```

`--tls-self-signed` writes `shell-tunnel-cert.pem` and `shell-tunnel-key.pem` on
first run and reuses them afterwards — a relay that minted a fresh certificate on
every restart would invalidate the trust every device was configured with. Name
the paths with `--tls-cert`/`--tls-key` to put them elsewhere.

The startup banner prints the join command a device needs, including a
`--relay-fingerprint` that pins this exact certificate — so a device trusts it by
copying one string, not a file, and the certificate does not need to name the
public address (see below). `--public-base` only sets the URL the banner
advertises; with fingerprint pinning it is optional.

A certificate without its key (or the reverse) is refused at startup, and an
unreadable or mismatched pair stops the relay rather than letting it serve
plaintext. The advertised URL becomes `https://…` automatically.

**The generated certificate does not expire** — the validity period is the
certificate library's default, `1975-01-01` to `4096-01-01`, and this product
does not narrow it. With fingerprint pinning that is irrelevant, since dates are
not consulted (below); with `--relay-ca` an ordinary verifier does look at them,
and the two tested here accept it. What it means either way is that **nothing
ever prompts you to rotate the key**, and the pair is reused across restarts by
design. Rotating is deleting both files and restarting — which mints a new
certificate, and therefore a new fingerprint, and therefore breaks the join line
of every device already attached. That is the reason the period was left alone
rather than shortened: a finite one turns that breakage into a scheduled event
you have to plan for.

Renewed certificates are picked up without a restart: the files are checked once
a minute, and a replacement is loaded for new handshakes while existing
connections keep the certificate they started with. A file that is unreadable
mid-renewal leaves the previous certificate in place rather than serving none.

A certificate that is not publicly signed has to be vouched for somehow, and
there are two ways. The banner suggests the first:

**Pin the certificate** (`--relay-fingerprint`). The relay prints a fingerprint;
the device is told to expect exactly that certificate:

```bash
shell-tunnel --relay https://relay.internal:8443 --enroll-token <t> --relay-fingerprint sha256:9f2a1c...
```

This is the SSH model. Nothing is copied but the string — which travels in the
same block of text as the enrolment token — and the certificate does not need to
name the address being dialled, because the certificate itself is what was
verified. Use it for self-signed relays. Do **not** use it for a publicly-signed
certificate, which is replaced on every renewal; there the authority is the
stable thing.

**Name the authority** (`--relay-ca`), for a private CA that signs several
relays:

```bash
shell-tunnel --relay https://relay.internal:8443 --enroll-token <t> --relay-ca ca.pem
```

`--relay-ca` *adds* to the public trust anchors, so a mixed fleet does not become
an all-or-nothing choice. Unlike a fingerprint, it requires the certificate to
name the address being dialled.

Which names a generated certificate carries is decided **when it is generated**,
and only then. On first run it takes the `--public-base` host, this machine's
hostname, the bind address, and the local names. On every run after that the
existing pair is reused as it is — adding `--public-base` to a relay that already
has a certificate does not add the name to it. The startup banner reports what
the certificate on disk actually covers, and names anything it was asked for and
does not have:

```
Certificate covers: relay-host, localhost, 127.0.0.1
             but not relay.example.com — an existing certificate is reused rather than reissued, …
```

To put a new name in, stop the relay, delete `shell-tunnel-cert.pem` and
`shell-tunnel-key.pem`, and start it again — which mints a new fingerprint, so
every device joining by fingerprint has to be given the new one. Devices already
joining with `--relay-fingerprint` are unaffected by the missing name itself:
that path pins the certificate and never checks the name.

There is deliberately no option to skip verification. Encryption without
authentication stops passive eavesdropping but not an active intermediary, who
would read the enrolment and capability tokens in the clear — and those are
shell access. Requires the `tls` build feature on the relay and
`relay-client` on the device; both ship in the release binaries.

### Attaching a device

```bash
shell-tunnel --port 3000 --preset operator \
  --relay https://relay.example.com --enroll-token <secret> \
  --device-name build-box -k <your-api-key>
```

```
Public URL:  https://relay.example.com/d/build-box   (via relay)
Try:         curl -X POST https://relay.example.com/d/build-box/api/v1/execute ...
```

Printed when the relay accepts the device, so it lands after the startup log
lines rather than with them. A key this server generated is announced before
that — it has to be, because a relay that never accepts the device leaves the
client retrying in backoff and the key would never be printed at all — so it is
not repeated here; the command above carries it.

A reconnect does not reprint this block. The URL is the same URL, and repeating
it would push the block you are reading off the screen; re-attaching is an
`INFO` line instead, on the same stream that reported the drop.

The device is named after the machine it runs on, so its URL survives restarts
without anyone naming hosts by hand. `--device-name` overrides that. Names accept
letters, digits, `-` and `_`, up to 64 characters; anything else is refused
rather than sanitized, because the name lands in a URL path. Re-attaching under a
name already held replaces the previous entry, so a device recovers immediately
after a network drop. The process it replaced, if still running, is told and exits
([Surviving a reboot](#surviving-a-reboot)) — so two machines sharing a hostname
knock each other off in turn, which is when to name them explicitly.

The local port is chosen by the OS unless `-p` says otherwise: behind a relay the
listener only ever talks to this process, so a port in use elsewhere is no reason
for startup to fail.

Set `-k` explicitly when the caller cannot read the device's console — otherwise
the generated key is only visible there.

### Finding attached devices

```bash
curl -H "Authorization: Bearer <enroll-token>" https://relay.example.com/relay/v1/devices
```

```json
{"devices":[{"attached_secs":42,"exchanges":17,"id":"build-box","idle_connections":4,
             "label":null,"last_exchange_ms":38,"last_seen_secs":3,"mean_exchange_ms":44,
             "public_url":"https://relay.example.com/d/build-box","slowest_exchange_ms":210}]}
```

**`idle_connections` is how many data connections the device has waiting** (since
0.32.0). Each proxied request takes one and asks the device for another, and a
device keeps four ready. A count that stays at zero while requests arrive means the
device is not managing to replace them — its new connections are being refused, a
rate limit on its outbound address for one (§5, *Rate limiting on the relay*) — and
its callers get `503 no data connection available`. Such a device still heartbeats
and still looks attached; this is the number that shows it. Both ends now say why at
the default log level — the device when it cannot open one, the relay when it closes
one it was offered — see the log lines in [§8](#8-failure-modes).

**The four `exchange` fields are how long this device has been taking to
answer**, and they are the way to tell a slow device from a slow relay without
guessing. They appear once the device has answered at least one proxied request
— a device nothing has called yet reports none of them rather than reporting
zero, because zero reads as answering instantly.

Read them for what they measure, which is narrower than "network latency":

- One measurement runs from the relay handing the request to the device's socket
  to the relay having the answer's headers and first body frame — the point it
  starts answering the caller. That is **transfer time and the device's own
  processing added together**, and the relay cannot separate them: its send returns
  as soon as the socket buffer accepts the frame. A request that runs a slow command
  shows up here as a slow exchange. Since 0.30.0 a streamed answer stops the clock
  at its first frame, so a long download or an event stream measures how soon it
  began, not how long it ran; with a device older than 0.30.0, which sends its
  answer in one frame, the first frame is the whole answer, as before.
- Waiting for a free connection from the device's pool is *not* included. That
  wait is the relay's queueing, and counting it would blame the device for it.
- Failed and timed-out exchanges are counted too. A device that stops answering
  is the slowest case there is, and leaving those out would make these numbers
  improve as things got worse.
- `slowest_exchange_ms` is there because the mean hides the case usually being
  looked for: one occasional very slow answer among fast ones.
- Everything resets when the device re-attaches — the counters live with the
  attachment, not with the name.

### A status page on the relay's machine

```bash
shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-self-signed --panel 8444
```

Since 0.39.0. Open `http://localhost:8444/` in a browser on the machine the relay
runs on. It shows every device the relay has seen since it started, those that need
a look first: whether it is attached, when it was over the last day, and since when
it has been gone. Opening a row adds where it connects from, how long it takes to
answer, and how its earlier connections ended. The page asks again every 5 seconds,
in Korean where the browser is set to it and in English otherwise.

**Not taking requests** is a device that is attached, has had no data connection
waiting for over 10 seconds and has answered nothing meanwhile — `idle_connections`
above, the state whose callers get `503`.
**Late to answer** is one whose heartbeat is overdue; the relay gives it up after 90
to 120 seconds of silence.

**It is reachable from that machine only, and asks for no credentials.** It listens
on `127.0.0.1`, never on the relay's own address, and answers only to that name and
`localhost`. Anyone who can use the machine can read device
names, addresses and times there, and change nothing. To read it from elsewhere,
forward the port (`ssh -L 8444:localhost:8444 <relay machine>`).

It is not a page on the relay's address because a device's answers are: a script in a
page from `/d/<name>/…` could read whatever else is served there, and a token typed
into it.

What it remembers is in memory, and starts over with the relay: a device that has not
attached since is not shown. A device without `--device-name` gets another id each
time it attaches, and is dropped from the page when it leaves. The request figures
are those of the latest connection. `GET /status` on the same port is the page's data
as JSON; it follows the page and is not a stable API — programs have
`/relay/v1/devices`.

### Calling a device

```bash
curl -X POST "https://relay.example.com/d/build-box/api/v1/execute" \
  -H "Authorization: Bearer <api-key>" \
  -H "Content-Type: application/json" -d '{"command":"echo hello"}'
```

### Reaching a device through a local port (`connect`)

```bash
shell-tunnel connect --relay https://relay.example.com --enroll-token <secret> --peer build-box
```

`shell-tunnel connect` is a local reverse-proxy to exactly one attached device — everything it
forwards still crosses the relay path above, just through a shorter URL: swap the base URL from
`https://relay.example.com` to the port `connect` prints, and `/d/build-box/...` stays the same.

```bash
curl "http://127.0.0.1:<port>/d/build-box/api/v1/execute" ...
```

It attaches to the same relay as an unnamed device of its own, which lets it try a **direct
socket to the peer** for filesystem API traffic (`/api/v1/fs/...`) instead of taking every byte
through the relay's bandwidth-limited hop. Every other route it forwards — `/execute`, sessions —
always takes the relay path above; direct is attempted for filesystem transfers specifically
because those are the requests a relay's per-chunk deadline and body ceiling bind the hardest
(§10). A WebSocket upgrade is not among them at all: `connect` refuses it outright (`501`, see
below) rather than forwarding it by either route.

The attempt is automatic and fails safe: `connect` asks the relay to signal the peer, the two
sides open a TCP connection to each other at the same moment — no port forwarding is configured
on either side, but whether the open actually succeeds still depends on the NATs and firewalls
between them, and when it does not the request simply falls back — and verify each other with a
certificate fingerprint exchanged over the relay, never a certificate authority, since there is
no hostname to verify against. If
signaling, the socket open, or the TLS handshake does not complete within a few seconds, or the
peer has no direct route to it at all, the request falls back to the relay path exactly as
before and `connect` waits roughly a minute before trying that peer directly again. A successful
direct connection is reused for subsequent requests to the same peer rather than reopened each
time, but it carries one request at a time — there is no pipelining or multiplexing over it.

**Known limitation:** the peer's address for the direct attempt is the one the relay observed on
its own control connection, not one the peer reports about itself. If the relay itself sits
behind a reverse proxy or load balancer, every attached device's observed address collapses to
the proxy's, and a direct attempt to any of them cannot succeed — every filesystem request then
falls back to the relay path, correctly and without failing the request, exactly as it would for
any other reason direct is unavailable. `--trusted-proxy`, with a proxy that sends the port of a
connection as well as its address, gives the relay back what the proxy hides (§5).

**The same collapse has a second cause, and it needs no proxy at all: a relay
placed inside the network of some of the devices it serves.** Every device on
that side is then observed at that network's one outbound address, so a peer
outside it is handed an address that does not route from where it stands, and
two devices *inside* it are handed an address they share — which a gateway
generally will not turn back on itself. This is the more common way to arrive
here than the proxy above, because putting the relay next to the machines it
serves is the obvious first thing to try. **A direct attempt is possible only when the
relay sits outside both peers' networks**, which is the same requirement a STUN
server has and for the same reason. A relay on a host with its own public
address meets it; one reached through a proxy does only as the paragraph above says.

**One of those two shapes the relay can recognise, and it now says so instead of
letting the attempt run.** When the address it observed for one device is private
to its own network and the other's is not, the punch is not unlikely but
meaningless — no packet from the outside peer can ever arrive — so the relay
answers the request immediately with the reason `unroutable-peer-address` rather
than signalling anything. The request then falls back after one relay round trip
instead of the several seconds a punch attempt is given, and the log line below
names that reason, which is the difference between "the network was unlucky
again" and "this can never work here". The other shape — two devices behind one
gateway, seen at the same address — is *not* refused: whether that opens depends
on the gateway turning traffic back on itself, which the relay cannot see, and
refusing a pair that might work is worse than spending the attempt.

**What a fallback looks like in the log.** Because the request still succeeds, the log is the
only place the lost fast path is reported at all — so the three ways a direct attempt is given
up on each say so at the default level, naming the peer and how long direct is paused:

```
INFO connect: direct connect to build-box timed out; using the relay for this request and pausing direct attempts for 60s
INFO connect: direct connect to build-box failed (<reason>); using the relay for this request and pausing direct attempts for 60s
INFO connect: direct connection to build-box broke mid-request; using the relay for this request and pausing direct attempts for 60s
```

**The relay says its part on its own side**, once per request it declines, naming both
devices — this is the only place the refusal above is reported to whoever runs the relay,
since the caller's log is on a different machine:

```
INFO relay: declined a direct connection: these two devices are observed on addresses that cannot reach each other. A direct attempt is possible only when this relay sits outside both devices' networks device_id=caller peer_device_id=build-box
```

**Not every relayed request produces one, and that is deliberate.** Each line above announces a
pause as it starts it; the requests that arrive *during* that pause take the relay without a
further line, since one per request would say nothing the pause has not already said. So the
count of these lines is the count of times direct was given up on, not the count of requests
that went the slow way.

A run of these against one peer is the symptom of the known limitation above, or of NATs that
will not open to each other — not of anything failing. A `WARN connect:` line is a different
thing: that is the relay itself being unreachable, and the request it names returned `502`.

It refuses a WebSocket upgrade (`501`) rather than forwarding it. It exits on Ctrl-C/SIGTERM, or
on its own after an hour with nothing forwarded through it.

### What decides how fast a relayed request is

Not a number this document can give you, and that is the useful thing to know
about it. What it can give you is the shape, which is what tells you where to
look when a transfer is slower than you expected.

The relay reads a request body **whole** and forwards it as one frame down one of
the device's data connections — one data connection taken from the device's pool per
request, and refilled afterwards. The response comes back the other way frame by
frame and is passed on as each frame arrives (since 0.30.0, when relay and device are
both 0.30.0 or newer; a device older than that sends its response as one frame, so the
caller receives it all at once at the end). Two consequences follow:

- **Effective throughput is roughly the slower of the two hops**: caller→relay
  and relay→device. A request body does not overlap them; a streamed response does.
- **The relay's own cost is small.** Measured over loopback, with the network
  taken out of the question, the forwarding path moved an 8 MiB download at
  78–98 MB/s and added 15–20 ms to an `/execute` round trip. That is the code
  path, not a promise about any deployment: on a real relay the two hops
  dominate and this measurement says nothing about them.

So when a relayed transfer is slow, the question is which hop, and the answer is
usually the relay host's own uplink — the one thing only whoever runs the relay
can measure. Sequential requests do not pay a handshake each time (each device
keeps a small pool of connections open and refills it as they are consumed), but
more than a handful of *concurrent* requests to one device will outrun that pool
and start paying for new connections.

The relay also closes and replaces every idle pooled connection on its own,
every 25s, whether or not anything has consumed one. A connection waiting in
the pool carries no traffic at all, so nothing would otherwise notice a NAT
table entry, firewall session, or intermediate proxy quietly dropping it —
the first request after a long gap would find out by failing with `502
device did not answer` and a retry would succeed once a fresh connection
replaced it. Recycling on a fixed interval well under common idle-connection
timeouts removes that gap instead of recovering from it: a request should
never again be the first thing to discover a pooled connection has gone
stale from sitting unused.

The recycle's close cannot reach a device over a path that has already died, so
since 0.33.1 the device ends its side too: a data connection still waiting for a
request is closed when the attachment that opened it ends. Before, it stayed open
until the process ended, and a device that kept reattaching could exhaust its
file descriptors and answer `503 no data connection available` until restarted.
If the device gives up a control connection that the relay still considers alive, a
request sent on one of those waiting connections before the device re-attaches
answers `502 device did not answer`; it did not run.
Likewise a request whose body has not arrived 120 s after its header — the relay's
own limit on an exchange — is given up on.

Chunk size is not a tuning knob for this. There is no per-chunk
acknowledgement and no window: a bigger chunk is one bigger frame. `chunk_size`
exists for the relay's body ceiling and its per-request deadline (§3.2), and the
server tells you the value it will accept — do not derive a throughput
expectation from it.

### Trust model

Two secrets, deliberately separate — they are not interchangeable:

| | Held by | Answers |
|---|---|---|
| `--enroll-token` | the relay | which **devices** may attach, and who may list them |
| `-k` / `--api-key` | each device | which **callers** may run commands there |

**A proxied request's `Authorization` is forwarded untouched.** The relay does not
read it, keep it, or log it — it belongs to the device's API key, which the relay
has no copy of and could not check. The one header the relay does read is the
`Authorization` on its own `GET /relay/v1/devices`, which carries the enrol token
rather than a device key; that is the relay authenticating a request *to itself*,
not looking at one passing *through* it.

**That is how the relay behaves, not something it is unable to do.** A caller's TLS
ends at the relay (or at the proxy in front of it), so the relay process — and
whoever runs it — handles device keys, commands and their output in the clear. Using
a relay means trusting it and its operator with everything that passes through.

Neither secret travels in a URL, so nothing leaks into the access logs of a proxy
in front of the relay.

**Single-tenant.** All devices share one enrol token, so anyone holding it can
attach connections for any device on that relay. Run a relay for devices you
own; it does not isolate tenants from each other.

What that allows, concretely: a holder of the token can attach **under the name of
a device that is already attached**. From then on requests for that name go to the
newcomer, with the callers' `Authorization` headers on them, and the device that
held the name stops with exit status 3, which the service recipes do not restart
([Surviving a reboot](#surviving-a-reboot)). `connect` takes the same token, so
everyone you let run it can do this to any device. Treat the enrol token as
equivalent to every device key on the relay, and replace it if it leaks.

### Rate limiting on the relay

Every relay route except `/health` is limited per client IP (100/minute by
default, `--no-rate-limit` to disable); behind a reverse proxy that is the proxy's,
one for everybody, without `--trusted-proxy`. This is not decoration, and it holds two
things back rather than one: enrolment attempts land on `/relay/v1/control`, so
without a limit a weak enrolment token can be guessed at line speed — and it is
also the only thing bounding the device-name lookup described below. A relay
started with the flag warns at startup for that reason; until 0.21.1 it took
effect in silence, while a *device* given the same flag had always warned.

**A device's own connections are charged and then refunded once it has proven
the enrol token**, so what accumulates against an address is failed and
abandoned attempts — which is what the limit is for. Before 0.19.0 they were
simply charged, and because the relay has a device open a fresh data connection
for every proxied request, the device's share of the budget was set by whoever
called it: public load on an address could spend the budget a device on that
address needed to stay attached. That is not a corner case where a relay and its
devices sit on one network behind one outbound address. A device turned away by
the limit — a `429` on the connection itself — now says so and says it will
recover (§8); it used to retry in silence. Refusals that come *after* the
connection is established, a rejected enrol token among them, are a separate
message and were always reported.

**A caller the relay refuses gets the refusal, even mid-upload.** Before 0.32.0 the
relay's `429`, and its `502 device is not connected`, were answered before the
request's body had been read; closing on unread bytes makes the operating system
reset the connection, and the reset discards the answer — so a throttled or
misdirected upload reached its caller as a dropped connection (a socket error,
`10053` on Windows) instead of a status it could act on. The relay now reads such a
body and throws it away before answering, up to 8 MiB and 10 seconds; past either it
answers anyway, and a reset is possible there as it is for any body over the ceiling.

**A proxied request that reaches an attached device is refunded the same way,
once the device has answered** — unless the answer was `401` or `403`. What
stays on the caller's tab: a device name that is not attached (`502 device is
not connected`, the lookup described below), a credential the device refused,
a body over the relay's own 8 MiB ceiling (refused before any device is
involved, §10), and a WebSocket upgrade (one slot per socket, however many
messages it carries). A caller talking to a device with a key it accepts spends
nothing here on ordinary requests, however many it makes. Before 0.25.0 every
proxied request was charged and kept, which made the budget a throughput cap:
at the relay's default 256 KiB chunk, 100 requests a minute is 26 MiB a minute,
and a chunked upload hit the ceiling every hundred chunks. It was worse when the
caller and the device shared an outbound address, which one company network
behind one gateway gives them: the caller's own chunks filled the bucket, the
device's replacement data connections were refused by it *before* the enrol
token they carry could earn their refund, the pool ran dry, and every request
to that device answered `503 no data connection available` until the window
slid. The device now logs a `WARN` when a data connection fails to open — this
reason among others; it used to say so only at `debug`, and only this reason at all.

It is also the *only* place per-caller limiting can work for proxied traffic. A
device replays each request to its own loopback listener, so the device's own
limiter sees `127.0.0.1` for every caller and cannot tell them apart — and
since 0.25.0 it does not try: a request the device's own relay client replays
carries a marker generated once per process, and the device's limiter steps
aside for it. (The marker is a secret the two halves of the hop share, not a
header name anyone can spell — a request from anywhere else carrying the header
is counted like any other and the header is dropped before any handler sees
it.) Before 0.25.0 the device counted every relayed caller as one client, and
its own 100/minute was a second ceiling of the same size on the same upload.
The relay still sees the caller's address (behind a reverse proxy, with
`--trusted-proxy`), and its numbers are the ones a relayed caller is told about. **A request arriving over a direct-connect socket (§5,
`connect`) carries no marker**: that path pipes bytes to the device's server
without parsing them, so the device's limiter still counts it as one loopback
client — 100 requests a minute shared by every direct peer, which at the direct
path's 4 MiB chunk is 400 MiB a minute. Nobody has reached that ceiling, because
a direct connection has not yet been observed to open outside a lab; it is
recorded here so the sentence above is not read as covering it.

Two limiters therefore sit in series on the proxied path, and a response can
only carry one set of `X-RateLimit-*` headers. Which set arrives, case by case:

- **The device's limiter refused** — its headers arrive untouched, `Remaining: 0`.
  Before 0.19.0 the relay overwrote them with its own, so the refusal could
  claim most of a budget was still free.
- **The relay's limiter refused** — the device is never reached and the headers
  are the relay's, `Remaining: 0`.
- **Neither refused** — the device's numbers if it sent any, otherwise the
  relay's. A device started with `--no-rate-limit` sends none, and neither does
  one that recognised its own relay client's marker (above) — since 0.25.0 that
  is every relayed request to a device — and the relay's budget is a real
  constraint on the caller, so filling the gap is honest. On a request the
  relay refunded, the count is the one *after* the refund.
- **The device refused for some other reason** — `too-many-uploads`, say, which
  is also a `429` but carries no limiter headers. No count is added: the relay
  allowed this request, so it has no spare capacity to claim on a refusal that
  is not its own.

### Relay endpoints

| Method | Path | Auth |
|---|---|---|
| `GET` | `/health` | none |
| `GET` | `/relay/v1/devices` | `Authorization: Bearer <enroll-token>` |
| `WS` | `/relay/v1/control` | enrol frame (device only) |
| `WS` | `/relay/v1/data` | attach frame (device only) |
| `ANY` | `/d/<device-id>/…` | forwarded to the device unchanged |

**Device names are discoverable without credentials.** The last row and the
`/health` row combine into something neither states on its own: `/d/<id>/…` is
forwarded as-is, so a device's own unauthenticated route is unauthenticated
through the relay too. `GET /d/<name>/health` answers `200` for an attached
device and `502 device is not connected` for a name that is not there, and
neither needs a token — so anyone who can reach the relay can ask whether a
given name is attached to it. Names are guessable: `--device-name` defaults to
the machine's own name.

What this does and does not give away: the *existence* of a name, and nothing
else. Reaching the device behind it still needs that device's API key, and a
request without one is refused by the device with `401`. The rate limit is the
only thing bounding the lookup itself, which is the second reason
`--no-rate-limit` is a bigger decision on a relay than it looks — and note that
a probe for a name that is *not* attached is the cheap case, because no device
is involved to spend anything further.

---

## 6. CLI reference

| Option | Description | Default |
|---|---|---|
| `-H, --host <ADDR>` | Bind address | `server.host` or `SHELL_TUNNEL_HOST`, else `127.0.0.1` |
| `-p, --port <PORT>` | Port | `server.port` or `SHELL_TUNNEL_PORT`, else `3000`; OS-chosen with `--relay` and in `connect` mode |
| `-c, --config <FILE>` | JSON config file | - |
| `-k, --api-key <KEY>` | Key callers present to run commands here. **Adds to** a config file's keys rather than replacing them (§7) — unlike `--capabilities`/`--preset`, which replace | - |
| `-l, --log-level <LVL>` | error / warn / info / debug / trace | `info` |
| `--log-file <FILE>` | Also write the log to this file ([§2](#2-running-it)) | stderr only |
| `--log-max-bytes <N>` | Rotate the log file past this size (keeps one generation); `0` never rotates. Needs `--log-file` | `67108864` (64 MiB) |
| `--no-auth` | Disable authentication | `false` |
| `--require-auth` | Enable auth, generating a key if none given and printing it on stdout | `false` |
| `--capabilities <C>` | Scope issued tokens, e.g. `exec,session.read` | full-control; `operator` when reachable |
| `--preset <NAME>` | `operator` / `file-write` / `file-read` / `full-control` | full-control; `operator` when reachable |
| `--no-rate-limit` | Disable rate limiting. Responses then carry no `X-RateLimit-*` headers — there is no budget to report | `false` |
| `--kill-orphans` | Kill whatever a command leaves running when the command ends (§3) | `false` |
| `--cors-allow-any` | Allow any CORS origin, and, with authentication off, obey web pages of any origin ([§4](#web-pages-of-other-origins)) | `false` |
| `--tunnel` | Publish via a Cloudflare quick tunnel | `false` |
| `--tunnel-command <C>` | Publish by running your own tunnel client | - |
| `--relay <URL>` | Attach to a relay (needs its enrolment token: `--enroll-token-file`, `SHELL_TUNNEL_ENROLL_TOKEN`, or `--enroll-token`) | - |
| `--device-name <N>` | Stable name to claim on the relay | this machine's name |
| `--follow-relay-updates` | Update to the version the relay runs, from its release, once idle ([§2](#following-the-relays-version)). Needs `--relay`, a fixed API key, a writable executable directory, and — on a Windows service — a restart-on-failure policy | `false` |
| `--allow-host <HOST>` | Also answer to this host name (repeatable) | local names, when loopback-bound and unpublished; no host checking otherwise |
| `--relay-fingerprint <FP>` | Expect exactly this certificate (no file, no name matching) | - |
| `--relay-ca <FILE>` | Also trust this authority when dialling a relay | public roots |
| `--audit-log <FILE>` | Append executions, denied requests, and file operations as JSON lines — [§4](#audit-trail) lists the kinds | off locally; `shell-tunnel-audit.jsonl` when reachable from other machines |
| `--audit-max-bytes <N>` | Rotate the trail past this size (keeps one generation); `0` never rotates | `67108864` (64 MiB) |
| `--fs-root <PATH>` | Confine the filesystem API to this directory | the whole machine |
| `--actions <FILE>` | Serve the named actions defined in this JSON file ([§3.2](#32-named-actions)). Read once at startup; any mistake in it ends startup | none |
| `--expose <NAME=URL>` | Pass `/x/NAME/…` to a loopback HTTP service ([§3.4](#34-exposed-services)). Repeatable. The URL must be `http://` on `127.0.0.1`, `[::1]` or `localhost`; anything else ends startup | none |
| `--checkpoint-root <DIR>` | Save this folder on request ([§3.5](#35-checkpoints)). Needs the next three flags; inside `--fs-root` when that is given | off |
| `--checkpoint-store <DIR>` | Where checkpoints are kept: new or empty, outside the folder and `--fs-root` | - |
| `--checkpoint-keep <N>` | How many checkpoints are kept | - |
| `--checkpoint-max-bytes <N>` | How many bytes of file content the store holds | - |
| `--checkpoint-max-file-bytes <N>` | Leave out files larger than this | whatever fits the store |
| `--fs-chunk-size <N>` | Upload chunk size, in bytes. Must stay under the relay's 8 MiB body ceiling — refused at startup at or above it. Sets the size for both a direct and a relayed request; without it, a relay-forwarded request is advertised a smaller size than a direct one (§10) | `4194304` (4 MiB) direct; `262144` (256 KiB) for a request that crossed a relay |
| `--check-update` / `--update` / `--no-update-check` | *(self-update builds)* | - |

The gateway's own socket is plaintext, and `--tls-cert`/`--tls-key`/
`--tls-self-signed` are refused at startup if given to one. Reach it through a
tunnel or a relay, which carry their own TLS, or put a reverse proxy in front —
[§5](#tls-without-a-proxy) covers terminating TLS on the relay instead.

**A proxy in front changes what the bind address means.** Whether authentication
is enforced is read from the bind address: a loopback bind is treated as local,
so authentication is off and no audit trail is written unless one is asked for.
A proxy does not change the bind address. It changes who can reach it — and
every request then arrives from `127.0.0.1`, so the gateway goes on treating
itself as local while being as reachable as the proxy is. Pass `--require-auth`
and `--audit-log` when a proxy is in front; in that posture neither is applied
for you.

If you miss it, the server says so once it has evidence. From 0.19.0 an
unauthenticated gateway warns — once, on the first request that carries
`X-Forwarded-For`, `X-Real-IP` or `Forwarded` — that something is proxying to
it while authentication is off. It stays a warning and nothing is refused: the
headers can be forged, and forging them only makes the server complain about
itself. Note what it cannot see: a proxy configured to pass none of those
headers leaves no evidence, and no warning appears. The paragraph above is
still the thing to follow.

`shell-tunnel relay [OPTIONS]` additionally accepts:

| Option | Description | Default |
|---|---|---|
| `--enroll-token <T>` | Secret devices present to attach (not `--api-key`). Visible to anyone who can list processes | generated |
| `--enroll-token-file <FILE>` | Read the enrolment token from this file instead, surrounding whitespace removed (since 0.35.0). Refused together with `--enroll-token`; a device and `connect` take it too | - |
| `--public-base <URL>` | Canonical public URL of the relay | derived from headers |
| `--panel <PORT>` | With `relay`: serve a status page on `http://127.0.0.1:<PORT>/`, for this machine only (§5) | none |
| `--trusted-proxy <IP>` | With `relay`: the address a reverse proxy in front connects from, whose `X-Forwarded-For` then says who is calling (§5). Repeatable; an IP address, not a name or a range. Not in 0.39.0 and earlier | none |
| `--tls-self-signed` | Serve HTTPS with a generated certificate, reused across restarts — its names are fixed when it is generated ([§5](#tls-without-a-proxy)) | `false` |
| `--tls-cert <FILE>` / `--tls-key <FILE>` | Serve HTTPS on the relay (given together) | `shell-tunnel-{cert,key}.pem` with `--tls-self-signed` |

`shell-tunnel connect [OPTIONS]` ([§5, Reaching a device through a local port](#reaching-a-device-through-a-local-port-connect))
takes `--relay`, `--enroll-token`, `--relay-fingerprint` and `--relay-ca` exactly as above, plus:

| Option | Description | Default |
|---|---|---|
| `--peer <DEVICE>` | Forward every request to this device, through the relay named by `--relay` | required |

It also takes `-p` to pin the local port and `-l` for the log level. The three it names above
are all required, and four flags it does not take are **refused rather than ignored**:
`-H/--host` (it always binds loopback), `--device-name` (the device it attaches as is unnamed
and lasts one invocation), `--tunnel`/`--tunnel-command` (it publishes nothing), and a bare
`relay` (that is the other subcommand). [§8](#8-failure-modes) quotes each refusal.

Environment: `SHELL_TUNNEL_HOST`, `SHELL_TUNNEL_PORT`, `SHELL_TUNNEL_API_KEY`,
`SHELL_TUNNEL_ENROLL_TOKEN`, `SHELL_TUNNEL_LOG_LEVEL`, `RUST_LOG`.

`SHELL_TUNNEL_ENROLL_TOKEN` (since 0.35.0) is the enrolment token for a relay, a
device or `connect`, unless `--enroll-token` or `--enroll-token-file` gives one;
empty counts as unset. It and `SHELL_TUNNEL_API_KEY` are not passed on to the
commands the server runs ([Surviving a reboot](#surviving-a-reboot)).

`SHELL_TUNNEL_HOST` and `SHELL_TUNNEL_PORT` set the bind address and the port
unless `-H` or `-p` names one, and a config file's `server.host`/`server.port`
work the same way. Until 0.14.0 none of them did: both fields were taken from
`-H` and `-p` on every start, and those flags carry their own defaults
(`127.0.0.1`, `3000`), so a configured value was overwritten even when you
passed no flag at all. **A config file that names `"host": "0.0.0.0"` now
binds there** — and a non-loopback bind is a reachable posture, so that server
requires authentication and writes an audit trail; see
[§2](#what-reachability-changes). Under `--relay` the local port is deliberately
left for the OS to pick, since nothing outside this machine dials it; passing
`-p` is what overrides that. `connect` follows the same rule for the same
reason, which is why the port it forwards on is one it prints rather than one
you already know ([§5](#reaching-a-device-through-a-local-port-connect)).

---

## 7. Configuration file

```json
{
  "server": { "host": "127.0.0.1", "port": 3000, "graceful_shutdown": true },
  "security": {
    "auth": { "enabled": true, "api_keys": ["key1"], "preset": "operator", "capabilities": [],
              "tokens": [{ "key": "key2", "label": "central", "capabilities": ["action:*"] }] },
    "rate_limit": { "enabled": true, "requests_per_window": 100, "window_secs": 60 },
    "cors": { "allow_any": false }
  },
  "transport": { "mode": "none", "command": null },
  "logging": { "level": "info" }
}
```

`transport.mode` is `none`, `cloudflared`, or `command` (with `command` naming
the client to run).

For most keys, passing the matching CLI flag overrides what the file says.
Four cases do not work that way, and each can surprise you:

- **`--api-key` adds to the file rather than replacing it.** A key in the file
  stays valid alongside a key given with `-k`, and alongside
  `SHELL_TUNNEL_API_KEY`. Replacing a key means editing the file, not passing a
  different one on the command line.
- **The `--no-auth`, `--require-auth`, `--no-rate-limit` and `--cors-allow-any`
  flags are one-way.** Passing one sets it; omitting one leaves whatever the
  file said. There is no flag that turns rate limiting back on for a file that
  disabled it.
- **`--preset` and `--capabilities` replace the shared scope, never a
  `security.auth.tokens` entry's.** Each of those keeps the scope written beside it
  ([§4](#keys-with-their-own-scope)).
- **A file asking for a tunnel or a relay changes the auth keys by itself.**
  `transport.mode` of `cloudflared` or `command` makes the server reachable, and
  a reachable server turns `security.auth.enabled` on and scopes an otherwise
  unscoped token to `operator` — with no flag passed at all. See
  [§2](#what-reachability-changes).

```bash
shell-tunnel -c /etc/shell-tunnel/config.json
```

---

## 8. Failure modes

Nothing fails silently: a requested public path that cannot be established ends
startup rather than serving local-only.

| Symptom | Meaning | Action |
|---|---|---|
| `tunnel error: \`cloudflared\` is not installed` | not on `PATH` | install it, or use `--tunnel-command` |
| `did not publish a public URL within 30s` | tunnel client never printed one | check its own output at `-l debug` |
| `Tunnel closed: the public URL is no longer reachable` | tunnel client died; server exited with it | restart (a new URL is allocated) |
| `--log-file … cannot be used: …` | the file cannot be opened, resolves inside `--fs-root` or `--checkpoint-root`, or is the audit trail | name a file in an existing directory outside both |
| `--no-auth cannot be combined with a publicly reachable server` | a tunnel, a relay, or a non-loopback bind | drop `--no-auth`, or bind loopback |
| `503 this device is restarting to finish an update; retry shortly` with `Retry-After: 30` | a device following its relay's version was idle and is swapping its binary ([§2](#following-the-relays-version)); `/health` still answers | retry after the header's delay — nothing was run |
| `Configuration error: --follow-relay-updates …` (exit 1) | an update could not be applied by this start: no `--relay`, a build without self-update, a generated API key, an executable directory it cannot write, or a Windows service without a restart policy | the line after it names the fix |
| device exits with status 4 (Windows), `restarting to finish an update` | an update was swapped in and the process ended so its supervisor starts the new binary | nothing — restart it, as the service's failure actions do. A device that stays down after this has no restart policy |
| `Configuration error: connect requires --relay` — likewise `--enroll-token (or --enroll-token-file, or SHELL_TUNNEL_ENROLL_TOKEN)`, `--peer` | `connect` needs all three before it can do anything: which relay to join, the secret to join it with, and which attached device to forward to ([§5](#reaching-a-device-through-a-local-port-connect)) | supply the one it names. It reports them one at a time, in that order |
| `Configuration error: --relay requires --enroll-token (or --enroll-token-file, or SHELL_TUNNEL_ENROLL_TOKEN)` (exit 1) | a device was given a relay but no enrolment token from any of the three | give it one — a file or the variable keeps it out of the process list |
| `Error: cannot read --enroll-token-file: <path>: <reason>` (exit 1) | the file is missing or unreadable by this account, or `the file is empty` once whitespace is removed | fix the path or the file's permissions for the account the service runs as |
| `Error: --enroll-token and --enroll-token-file cannot be used together` (exit 1) | both were given; nothing says which was meant | keep one. `SHELL_TUNNEL_ENROLL_TOKEN` alongside either is not an error — the flag wins |
| `connect and -H/--host cannot be used together` | `connect` always binds loopback — nothing outside this machine dials the port it opens, so a bind address is not a choice it offers | drop `-H`. `-p` *is* accepted and pins the local port, which is otherwise OS-chosen ([§6](#6-cli-reference)) |
| `connect and --device-name cannot be used together` | `connect` attaches as an unnamed device that exists for the one invocation; a stable name would name nothing worth addressing later | drop `--device-name`. The name that matters is `--peer`, the device being forwarded to |
| `connect and --tunnel cannot be used together` — or `--relay and --tunnel …`, whichever conflict is reached first | `connect` reaches a device *through* a relay; it publishes nothing of its own, so there is nothing for a tunnel to publish | drop `--tunnel`/`--tunnel-command` |
| `connect and relay cannot be used together` | `shell-tunnel connect` and `shell-tunnel relay` are separate modes, and the second was given as a bare word | run one or the other |
| `A publicly reachable server writes an audit trail, and its default location (shell-tunnel-audit.jsonl) resolves inside --fs-root` | the working directory (where the default audit log lands) sits inside `--fs-root`, and no `--audit-log` was given | pass `--audit-log` with a path outside the fs root, or point `--fs-root` elsewhere |
| `A publicly reachable server writes an audit trail, and its default location (shell-tunnel-audit.jsonl) cannot be created` | the working directory is not writable — a read-only service directory, a share, a protected install location | start the server somewhere writable, or pass `--audit-log` with a path elsewhere |
| `403 origin-not-allowed: …` or `403 fetch-site-not-allowed: …` | authentication is off and a browser made the request for another origin ([§4](#web-pages-of-other-origins)) | for a browser interface, start with `--require-auth` and send the key, or accept any page with `--cors-allow-any` |
| `Configuration error: checkpoints need --checkpoint-root, … together; missing: …` (exit 2) | some of the checkpoint flags were given without the others | add the ones it names |
| `Configuration error: …--checkpoint-…` or `checkpoints cannot be set up: …` (exit 2) | the folder or the store is placed or owned in a way §3.5 refuses, or the store is in use | the line says which |
| `501 checkpoints-not-enabled` | this server was started without `--checkpoint-root` | start it with the flags, or do without |
| `409 checkpoint-busy` | a checkpoint is being saved or removed, or a dry run is comparing one | poll the running one and send again; nothing was started |
| `422 label-too-long` | a checkpoint's label is over 200 characters | shorten it; nothing was started |
| `422 bad-path` / `no-such-path` | a restore's `paths` has an entry that is not a path inside the folder, or is in neither the checkpoint nor the folder | write it as the checkpoint lists paths: `/` between names, no `.` or `..` |
| `409 checkpoint-not-ready` / `checkpoint-of-another-folder` | a restore was asked of a checkpoint that failed, or that was taken with another `--checkpoint-root` | choose another checkpoint |
| `409 not-quiescent` | a restore was asked for while this server was doing something else; `busy` counts what, by kind | close WebSockets, finish or cancel uploads, end processes or send `"stop_processes": true`, and send again; nothing was changed |
| `503` with `"error":"restoring"` and `Retry-After: 5` | a checkpoint is being restored | retry once its `state` is `ready`; the request was not carried out |
| `relay refused this connection: HTTP 429` | the relay is rate limiting this device's **address**, not rejecting the device | transient — the device keeps retrying and attaches once the address is under the limit. If it persists, something else on this outbound address is spending the relay's per-address budget: raise the relay's limit, or give the device an address of its own |
| `could not open a data connection to the relay: the relay answered HTTP 429 …` (device log, `WARN`) | same cause, on a replacement data connection: the device stays attached but cannot refill its pool, so callers get `503` | same remedy. Before 0.25.0 a caller sharing the device's address caused this with nothing but its own upload, and the line was `debug` only |
| `could not open a data connection to the relay: <reason>. Requests to this device answer 503 while none is waiting` (device log, `WARN`) | a replacement data connection failed for the reason named — `could not connect`, `the TLS handshake failed`, `the relay refused the upgrade: HTTP <status>`, `the handshake failed`, `no answer from the relay within <time>`. The device stays attached but cannot refill its pool, so callers get `503 no data connection available`. Said once per distinct reason a minute, with `(N more like it since the last report)` | fix what the reason names. Before this release every reason but `429` was `debug` only, so a device could answer `503` for as long as the cause lasted while its log said it was attached |
| `refused a data connection from <address>: <reason>` (relay log, `WARN`) | the relay closed a device's data connection instead of pooling it: the enrol token it presented is wrong, no device is attached under that name (the control connection dropped first), or it was opened under an attachment that has since been replaced. Said once per reason a minute | match the device's `--enroll-token` to the relay's; for the other two, the device is mid-reconnect and the next connection is the one that counts — if the line repeats while `idle_connections` stays `0`, read the device's own log at the same time |
| `relay refused this device (bad-token)` | enrol token mismatch | device retries with backoff |
| `relay refused this device (bad-device-name)` | name is not URL-path safe | letters, digits, `-`, `_`, ≤64 |
| `another process attached to the relay as '<name>' and now receives this device's requests, so this one has stopped` (exit status 3) | a second process attached under the same `--device-name`; the relay routes the name to the latest one ([§ Surviving a reboot](#surviving-a-reboot)) | intended when moving a device into a service. Otherwise two processes share a name: stop one, or rename one. Restarting this one takes the name back and stops the other |
| `cannot start the server/relay: <addr> is already in use by another program` | something else holds that port | `-p` with another port, or stop the holder — the message names the command that finds it. Nothing is printed before the port is taken, so a banner means the port is genuinely held |
| `cannot reach relay: … Nothing answered at <host:port>` | the connection was neither answered nor refused — something between the device and the relay is dropping it | not a flag problem. Check whether the device can open *any* outbound connection to that port; a relay on a port the network already allows out is the usual fix |
| `cannot reach relay: … <host:port> was reached, and nothing is listening on it` | the address and route are fine; the relay is not serving there | check the relay is running and bound to that port |
| `… is set, and this client does not use it` | a proxy environment variable is set, and the device dials the relay directly | on a network that requires a proxy for outbound connections, that alone explains the failure — there is no proxy support to turn on |
| **401** on an API call | missing or unknown token | supply `Authorization: Bearer …` |
| **403** on an API call | token lacks the capability | issue with `--preset`/`--capabilities` |
| `--expose cannot be used: …` (exit status 2) | an `--expose` value is not `<name>=<url>`, the URL is not plain `http://` on loopback, or a name is given twice — the message names which | fix the value; no service is exposed until every one is valid |
| `Configuration error: `expose:<name>` grants a service that is not exposed` — or `expose:*` with nothing exposed (exit status 2) | a grant names a service no `--expose` defines | expose it, or correct the grant |
| `--actions <FILE> cannot be used: … action '<id>': …` (exit status 2) | a definition is wrong — the message names the action and the field | fix that definition; the whole file is refused, not just the action |
| `` `action:<id>` grants an action that is not defined `` (exit status 2) | `--capabilities` names an action the `--actions` file does not define | correct the name, or define it |
| **422** `INVALID_PARAMS` on `/api/v1/actions/{id}` | a parameter is missing, unknown, or the wrong shape; `details` names it | send what `GET /api/v1/actions` lists for that action |
| **429** | rate limit | wait `Retry-After` seconds. `X-RateLimit-Remaining` is `0` on a refusal, over a relay as well as directly (§5) — before 0.19.0 a relayed one reported the relay's spare budget instead. Over a relay, a `429` means device-name misses or refused credentials from your address — or from anyone's, behind a reverse proxy the relay was not told about (§5) — not volume: a request an attached device accepts is refunded (§5, since 0.25.0). Before 0.25.0 it meant volume too — 100 relayed requests a minute, from either limiter — which is where a chunked upload stopped every 26 MiB |
| `relay certificate does not match --relay-fingerprint` | the pinned value is not the certificate the relay is serving — a relay that regenerated its certificate has a new one | the message prints both fingerprints; copy the relay's current one from the `Devices join with:` line of its banner ([§5](#tls-without-a-proxy)). Retrying does not help until the pin or that certificate changes |
| `invalid peer certificate: BadSignature` | `--relay-ca` is not the certificate the relay is serving | copy the relay's *current* `shell-tunnel-cert.pem` |
| `invalid peer certificate: certificate not valid for name "<host>"` | certificate does not cover the dialled name — the relay banner says so too, on the line under `Certificate covers:` | delete the certificate and key, then restart the relay with `--public-base <name>`; or join with `--relay-fingerprint`, which does not check the name |
| **502** `device is not connected` | device is not attached | check `/relay/v1/devices`. The request never reached the device — safe to retry |
| **502** `device did not answer` | the relay could not complete the exchange with the device | see below. The request may already have run |
| **502** `device could not reach its local server` | the device never got a connection to the server it fronts | **nothing ran** — safe to retry any request. Check that server is up |
| **502** `device sent the request to its local server but got no answer` | the device connected and sent the request, and the exchange then ended with nothing coming back | **the outcome is unknown, not failed** — the request may have been carried out in full. Treat it like `504` (below), not like the row above. ⚠ Until 0.24.0 both of these said the row above's sentence, so a request that had been delivered was reported as one that never left; a `502` from an older device cannot be told apart |
| **413** on a large `GET .../fs/file` | response body over the relay's 16 MiB ceiling — only when the relay or the device is older than 0.30.0, which do not stream (§10) | fetch it in pieces with `Range` (§3.1), or upgrade both; the whole-file form cannot cross a relay that does not stream. Read-only — always safe to retry, though retrying without `Range` answers the same `413` again |
| **503** from a relay URL | device attached, no free connection | retry; `Retry-After: 1`. The request never reached the device — safe to retry |
| **504** from a relay URL | device did not answer in 120s | **the outcome is unknown, not failed** — the request may have been carried out in full and only the answer lost. Never treat it as "did not happen". For an upload chunk, ask the session where it is (§3.2) and continue from there; for `/execute`, the command may still be running on the device |
| **413** | request body over 8 MiB (refused by the relay, and — since 0.24.0 — by the server itself with the plain-text `request body exceeds the server's ceiling`, on every route), over 2 MiB on a route that does not set its own ceiling — `.../execute`, `POST .../fs/uploads` — (refused by the server), an upload chunk over `chunk_size`, or a relayed response over the relay's 16 MiB ceiling (row above) | split the request; bulk bytes belong in an upload session, not in a JSON body. For the response-side case, use `Range` instead |
| **409** `offset-mismatch` on a chunk `PATCH` | chunk does not continue from the session offset | resend from the `offset` in the body. This is also the cheapest way to recover from a `504` — resending the lost chunk unchanged answers with the true offset (§3.2) |
| **409** `destination-busy` on `POST .../fs/uploads` | a live session already targets this path | the body names it in `upload_id`. Resume it (`GET .../uploads/{upload_id}` for its offset) or abandon it (`DELETE`). An idle session is swept after an hour, but do not wait for that |
| **422** `EMPTY_COMMAND`, `MULTILINE_COMMAND`, `INVALID_COMMAND`, `WORKING_DIR_UNUSABLE` (lower-case with hyphens on `/api/v1/processes`) | the command or its directory was refused (§3) | **nothing ran**; change the request. Retrying it unchanged answers the same |
| **422** `checksum-mismatch` on `.../complete` | assembled bytes do not match the declared `sha256` | the session is discarded; open a new one |
| **507** on an upload | destination's filesystem is out of space, or a quota on it is exhausted | free space and retry. A quota counts on both platforms — `EDQUOT` on Unix, `ERROR_DISK_QUOTA_EXCEEDED` on Windows — so a volume with space left can still answer this |
| **422** `unknown field \`…\`, expected one of …` | a JSON body carries a field this server does not recognise — usually a misspelling such as `workingDir` for `working_dir`, or an `args` array, which `/execute` does not take (§3) | use the name the message lists. Nothing ran |
| **422** `unknown field \`…\`, there are no fields` | `POST /api/v1/sessions` carries a body with anything in it. Create took `shell`, `working_dir` and `env` until 0.20.0 and none of them ever reached a command; they are gone rather than ignored (§3) | drop the field. Set `working_dir` and `env` on each **execute** instead, where they do take effect. Nothing ran |
| **400** on `POST /api/v1/sessions` with an empty body | `Content-Type: application/json` was declared and no body sent. The route wants no body at all, but a declared JSON body still has to be one | send no content type and no body, or send `{}`. Nothing ran |
| **400** `Failed to deserialize query string: … unknown field \`…\`` | a query string carries a parameter this server does not recognise, such as `dryRun` for `dry_run` | use the name the message lists. Nothing was changed |
| **409** `destination-exists` on `PUT .../fs/file` or `POST .../fs/move` | something is already at the destination | pass `overwrite=true` to replace a file; a directory is never replaced (`409 destination-is-directory`) |
| **409** `destination-busy` on `PUT .../fs/file` or `POST .../fs/move` | an upload in flight names that path, or a path under the tree being moved (§3.1) | cancel the upload or wait for it to finish, then retry |
| **404** `process-not-found` on `.../processes/{id}` | no such handle: deleted, kept past its hour after exit, or the server restarted | handles do not survive a restart (§3.3) |
| **429** `too-many-processes` on `POST .../processes` | 64 handles exist | `DELETE` the ones you are done with |
| **409** `stdin-unavailable` on `POST .../processes/{id}/stdin` | stdin was not requested at start, or has been closed — by `close=true`, or by the process | start with `"stdin": true` |
| **409** `stdin-backlog-full` on `POST .../processes/{id}/stdin` | 4 MiB of input is already queued that the process has not read | wait for `stdin_pending` to fall, then send again |
| **202** `{"pending":N}` on `POST .../processes/{id}/stdin` | the write's wait ended with `N` bytes not yet taken; they stay queued | not an error — read `stdin_pending` on the handle, or send the next write, which waits behind it |
| **409** `cross-device` on `POST .../fs/move` | source and destination are on different filesystems | a move does not copy: download and upload, or run the copy as a command |
| **413** `body-too-large` on `PUT .../fs/file` | the body is over one upload chunk (`limit` in the body) | send it through `POST /api/v1/fs/uploads` (§3.1) |
| **404** on `POST .../fs/mkdir` | the parent does not exist | pass `parents=true` |
| **400** `recursive-required` on `DELETE .../fs/file` | path is a real directory | pass `recursive=true` to remove it and everything under it |
| **409** `staging-in-tree` on `DELETE .../fs/file` | an upload's staging directory is under this directory — which, under `--fs-root`, is the jail root rather than the destination's parent, so an upload merely *destined* into the tree does not raise this (§3.1) | cancel it or wait for it to finish, then retry. `dry_run=true` still answers `200`, with `staging_in_tree: true`. For the case this does *not* refuse, read `uploads_into_tree` in the `200` — a non-zero count means the removal will be undone when those uploads complete (§3.1) |
| **500** `partial-delete` / `preview-incomplete` on `DELETE .../fs/file?recursive=true` | some entries survived a removal, or could not even be enumerated during a preview | see `failures` in the body; nothing was removed for `preview-incomplete` |

A relay connection that drops is retried with exponential backoff (1s→60s); the
device keeps its URL, so callers need no change. A *tunnel* that dies takes the
server down instead, because a restart would allocate a different URL.

**A connection that goes quiet is treated as dropped.** Since 0.28.0 a device that
has heard nothing from the relay for 90 seconds — not even the acknowledgement every
heartbeat gets — logs `relay has sent nothing for …s …; treating the connection as gone
and attaching again` at `WARN` and reattaches. Before, a connection that died without a
close (the relay's side gone, the device's socket still open) was only noticed when the
operating system gave up on it: callers got `502 device is not connected` for 16 minutes
and longer while the device considered itself attached, and in one report it never
noticed at all.

**Which relay a device is attached to, and its version,** is logged on every attach at
`INFO`: `attached to relay <url> (relay version 0.28.0)`. A relay older than 0.28.0 does
not say, and the line reads `older than 0.28.0 — it does not say`. Several fixes need
the relay and the device at the same version; this is how whoever runs a device can tell
without access to the relay — the relay does not publish its version on `/health`.

**A caller can read it too, since 0.31.0**: a relay device's `GET /api/v1` carries
`relay`, with the version that relay reported when this device last enrolled — through
the relay or locally, with any valid token:

```bash
curl -s "$RELAY/d/build-01/api/v1" -H "Authorization: Bearer $KEY"
# {"name":"shell-tunnel","relay":{"enrolled_at_ms":1792427671678,"version":"0.31.0"},
#  "status":"running","version":"0.31.0"}
```

`relay.version` is `null` for a relay older than 0.28.0, which does not report one, and
`relay` is absent on a server that is not a relay device, or has not enrolled yet. It is
the *last* enrolment: a device that has since lost its relay keeps reporting it until
the next one.

### What many commands at once do to everything else

Commands queue rather than fail. Each one in flight occupies one thread of the
runtime's blocking pool for as long as it runs, and the server leaves that pool
at the runtime default — **512**. So the 513th concurrent command does not run
late, it does not *start* until one of the 512 finishes.

A command's `timeout_secs` (§3, ceiling 300 s) bounds how long it *runs*, not how
long it holds its thread: tearing a timed-out command down happens on that same
thread afterwards. Since 0.21.0 that teardown is a system call on both platforms
— a job object on Windows, a process-group signal elsewhere — and was measured at
**0.097 ms**, so the timeout is now a close approximation of how long the thread
is held.

Before 0.21.0 the Windows teardown ran `taskkill`, and paying a process spawn to
end a process cost what a spawn costs on that machine: **238 ms** measured on a
quiet workstation, **6.12 s** on the same machine while it was busy, over **28 s**
under a parallel build. If you sized a concurrency budget against that, it can
come down.

Requests that do their own blocking work — the filesystem API, and anything that
writes an audit entry — draw on that same pool, so they queue behind commands
too. **`GET /health` does not**: it touches no pool and is answered by the
runtime's worker threads, which the commands are not holding. That is what makes
it usable as a liveness probe on a busy server, and it is the reason blocking
work is put behind the pool in the first place.

Measured rather than reasoned, on a deliberately small pool so the boundary is
observable: with a pool of four, one command took 2.69 s, four together 2.94 s —
they overlap — and five 5.50 s, the fifth waiting a whole round. With every
thread of the pool held, `/health` answered in 2.5 µs while a request that writes
an audit entry took 2.96 s, against 1.57 ms for the same write with the pool
free. The 512 above is the shipped pool size, not a figure extrapolated from
those runs.

There is no concurrency limit to configure. If you need one, impose it in the
caller.

### Which failures are safe to retry

A relay failure does not tell you, on its own, whether the request ran. Some of them do —
and *which* sentence a `502` carries is the whole of the distinction, so read the body, not
just the status:

- **`502 device is not connected`** and **`503`** are decided *before* the relay hands the
  request to a device. Nothing ran. Retrying is safe for any request.
- **`502 device did not answer`**, **`502 device sent the request to its local server but
  got no answer`**, and **`504`** happen *after* the exchange started. The device may have
  run the command and failed only on the way back. Do not blindly retry a request that is
  not safe to run twice.
- **No status at all** — the connection was reset or aborted and the client saw a socket
  error rather than a response — belongs with the *after* group, on either path, relayed or
  not. The request may have been delivered in full before the connection went. For an
  upload chunk the session says where it stands (§3.2); for anything else, observe the
  effect before running it again.
- A relayed **`413`** on `GET .../fs/file` is neither of these — it means the file's whole-file
  response is too big for a relay that does not stream to carry (above), not that the
  exchange failed. `GET` has
  no side effect, so it is always safe to retry; retrying without `Range` just answers `413`
  again.

shell-tunnel does not deduplicate requests: there is no request id, and no result cache.
A retried `POST /execute` is a second execution. Callers that issue commands which must
not run twice need to check the effect themselves before retrying — via a subsequent
`fs` or `execute` call that observes whether the first one landed.

---

## 9. Build features

The default build links no TLS stack, HTTP client, or WebSocket client.

| Feature | Adds | In release binaries |
|---|---|---|
| *(default)* | nothing | ✅ |
| `self-update` | `--update` / `--check-update` | ✅ |
| `tls` | `--tls-cert` / `--tls-key` — a relay serving HTTPS in-process (§6) | ✅ |
| `relay-client` | `--relay` (device side; TLS + WS client) | ✅ |

```bash
cargo build --release                              # zero-dependency core
cargo build --release --features relay-client      # + relay device support
```

The relay *server* (`shell-tunnel relay`) runs in any build. Official release
binaries include both features, so a downloaded binary can do everything
documented here.

---

## 10. Limits

- **Relay proxies request/response HTTP and WebSocket.** Since 0.30.0 a response —
  server-sent events and long downloads included — streams through the relay when the
  relay and the device are both 0.30.0 or newer. The relay gives the device 120 s to its
  response headers and first body frame, then 120 s of silence between frames, with no
  limit on the total. A response that breaks after its status was sent ends without its
  terminating chunk, so a caller can tell it was cut short. With an older relay or an older
  device, a response is collected whole first and the whole exchange has 120 s.
- **Relay is single-tenant** (one shared enrol token, no isolation between devices).
- **8 MiB** request body limit through the relay. Over it, the relay answers **413
  `request body over the relay's ceiling`** — naming which ceiling, because the device's
  own route limit behind it answers `413` too and calls for something different.
  ⚠ **Whether you receive that answer depends on your client.** The relay refuses while the
  body is still arriving and then closes, and closing on top of bytes it never read makes
  the operating system send a reset — which discards whatever your client has not read yet,
  including the answer. A client that reads the socket while it writes (`curl`, and every
  mainstream HTTP library) gets it; one that writes the whole body and only then reads
  usually does not, and sees a dropped connection instead. Measured on a 9 MiB body: `curl`
  every time, a write-then-read client 4 times in 40. Sending a body this large is a
  mistake in any case — that is what an upload session is for (§3.1) — so the practical
  advice is unchanged; what changes is not to expect a tidy `413` to explain it.
  Deliberately not fixed by reading the oversized body anyway: that is the denial of
  service the ceiling exists to prevent.
  Since 0.24.0 the server enforces the same ceiling itself, on every route and outside
  every check that can refuse a request, answering **413 `request body exceeds the
  server's ceiling`** in plain text. It is there for a reason that has nothing to do with
  size: a body under the ceiling is read off the connection *before* anything refuses the
  request, because a refusal answered on top of bytes still in flight is discarded by the
  connection reset that closing then provokes — which is how a route's `413`, or a `401`,
  used to reach a relayed caller as a `502` claiming the device could not reach it
  ([§8](#8-failure-modes)). It is not new exposure: the chunk-upload route already
  accepted bodies this size, so the largest body the server will hold is unchanged.
- **2 MiB** request body limit on the server's own routes — the lower of these two, so an
  oversized `POST .../execute` or `POST .../fs/uploads` meets it first, with or without a
  relay, and gets **413**. The `.../fs/uploads/{id}` routes are the ones that set their own
  ceiling instead (8 MiB), which is what lets `chunk_size` be as large as it is. Bulk bytes
  belong in an upload session; a large JSON body is not a supported way to move them.
- **16 MiB** per frame through the relay (`relay::MAX_RELAY_FRAME`, declared by this crate
  since 0.21.1 — before that it was a WebSocket library default this crate never set, so
  the number here rested on a dependency). Since 0.30.0 that bounds one frame, not a
  response: a device sends a large response as many small frames to a relay that streams
  (both 0.30.0 or newer), so a `GET .../fs/file` of any size crosses the relay whole.
  **With an older relay or an older device it is still a response ceiling**, and the one a
  large download reaches first: over it, the device answers **413** itself, before it reads
  a byte — every request the relay forwards carries the ceiling as a header, and the device
  checks the file's size (or a `Range` request's length) against it up front; a relay that
  streams adds a second header that lifts that check. A relay old enough to send neither
  gets the same **413** the slow way instead — the device reads and sends the whole file,
  and the relay's own read of that oversized frame is what fails. Either way, Range
  requests are the way to fetch a bigger file through such a relay (§3.1); nothing about
  the file itself is wrong.
- Each device keeps **4 idle connections** pre-opened; beyond that, requests wait
  briefly for a refill and get **503** after 5 seconds.
- **`--fs-chunk-size` is refused at startup only at or above 8 MiB**, not below it — a
  value one byte under the ceiling (`8388607`) is accepted and sits directly against the
  relay's own body limit, leaving no margin.
- **Behind a relay, size is not the binding constraint — the deadline is.** The relay
  buffers a request body whole and forwards it as one frame, and gives the device 120s
  to begin its answer. So the time a chunk needs grows with its size while the
  budget does not, and a chunk too large for the link fails **at zero bytes** with `504`
  rather than transferring slowly. This is a property of **the request**, not of the
  device: a device advertises **256 KiB** instead of 4 MiB only for an upload request
  that actually crossed a relay, so that size clears the deadline on a link sustaining
  about 2 KB/s. A caller reaching a relay-joined device directly — including over a
  direct-connect socket (§5) — is told the plain 4 MiB default, since that leg is never
  bound by the relay's deadline at all. Passing `--fs-chunk-size` explicitly overrides
  both to the same value and warns if it is larger than the relay-safe size — the
  override is honoured because only the operator can know the relay↔device link is
  fast. **The startup banner names both sizes whenever they differ**, under `File API:`,
  so a deployment that hands out different numbers by path says so rather than leaving
  it to be discovered from a response body.
- Quick tunnels change URL on every restart and are documented by Cloudflare as
  testing-only.
- Command content is not filtered; capability scoping is the control.
