# Changelog

Notable changes per release. Dates are UTC. This project is pre-1.0, so a minor
bump may carry a behaviour change; breaking items are called out explicitly.

## 0.40.0 — 2026-12-20

### Added

- **A relay behind a reverse proxy can tell its callers apart**: `--trusted-proxy <IP>` names the
  address the proxy connects from, and the relay then takes the address of a caller or device from
  the `X-Forwarded-For` the proxy sends. Without it everybody behind the proxy shares one rate-limit
  budget, and the status page and a device's audit trail show the proxy. The header is ignored on
  every other connection, and nothing changes unless the flag is given. `docs/USAGE.md` §5.

### Changed

- **Library: `RelayConfig` has a field more**, `trusted_proxies`; `RelayConfig::new` leaves it empty.

### Fixed

- **A device tries every address a relay's name has**, not only the first. Where a name has an IPv6
  and an IPv4 address and the relay answers on one of them, whether the device could attach
  depended on which the system gave first.

## 0.39.0 — 2026-12-19

### Added

- **A status page for a relay**: `shell-tunnel relay --panel <PORT>` serves one on
  `http://127.0.0.1:<PORT>/`. It shows which devices are attached, which have left, when and how,
  and which are attached without being able to take requests. Only the relay's own machine reaches
  it; nothing is served unless the flag is given. `docs/USAGE.md` §5.

## 0.38.0 — 2026-12-19

### Changed

- **A first checkpoint of many small files takes less time on Linux**, where waiting for the disk
  after each file was most of it: several are now waited for together. Nothing is relied on before
  it is on disk, as before.

### Fixed

- **An automatic update on Linux is not put off for six hours because a command started while the
  new binary was being tried.** The system refuses to run a file that is still open for writing,
  which it could be for a moment; the trial now waits for that.
- **A connection to a machine that lost power or its network is closed in the end.** Without
  anything left to send on it — an open WebSocket, a connection kept for the next request — a
  server, relay or device held it until the process ended, and a socket with it. They now use TCP
  keepalive, which on default system settings notices after about two hours. `docs/USAGE.md` §3 said
  that this was so already.
- **A direct connection whose peer never finishes the TLS handshake is given up after 10 s**, instead
  of never.

## 0.37.2 — 2026-12-19

### Fixed

- **A restore puts nothing into a directory that someone else can open again (security).** Where a
  directory had been replaced by another account's, a restore by a server that cannot give it back
  — any on Windows, one that is not root on Unix — put into it what had been in the closed one, and
  its owner could let themselves in. Such a directory is now left alone with all it holds, and
  listed in `kept` as `belongs_to_another`, a new reason. On Windows this takes a checkpoint made by
  this version.
- **A restore puts nothing into a directory it could not close (security).** It went on to fill one
  whose permissions it had failed to set; what belongs in it is now in `failed` with it.
- **A directory whose access list cannot be read is not taken for one that has not changed
  (security)**, on Windows. It is not saved, and not filled.

## 0.37.1 — 2026-12-18

### Fixed

- **A restored file belongs to whom it belonged when it was saved, on Unix with a server running
  as root (security).** 0.37.0 gave it to the owner of the directory it was in, or of the file that
  had taken its place. Someone who could write to a directory, but not read another account's file in
  it, could remove that file, wait for the folder to be restored, and find its content theirs to
  read. The same went for a directory closed to others that they replaced with their own: what was
  restored into it was open to them. A checkpoint now records the owner and group, and a restore
  gives both back, to directories before anything is put into them. A checkpoint 0.37.0 took does
  not have them, and what comes back from it belongs to the server's account: take a new one.
- **A restored file or directory whose group could not be given back is not opened to the group it
  got instead**, on Unix with a server that is not root.
- **A restored file or directory keeps its own access list on Windows (security).** 0.37.0 gave a
  file that was missing only what its directory gives, and one that was replaced the list of
  whatever was there, so a file closed to others could come back open to them — whichever account
  the server ran as. The list is now recorded, counts as a difference, and is set before any
  content is written. A replaced file no longer keeps its alternate data streams, compression or
  encryption. Who owns a file is still not recorded on Windows; `docs/USAGE.md` §3.5 says in which
  folders not to use a restore for that reason.
- **`--tunnel` finds the URL of a provider that prints it and exits at once.** It could be reported
  as never having published one.
- **A session is no longer reported as running once a WebSocket caller has its command's result.**
  Asked for at that moment, the session could still answer `"running": true`.

## 0.37.0 — 2026-12-18

### Added

- **Checkpoints of one folder.** `--checkpoint-root`,
  `--checkpoint-store`, `--checkpoint-keep` and `--checkpoint-max-bytes` (optionally
  `--checkpoint-max-file-bytes`) turn on `/api/v1/checkpoints`: save the folder as it is, list,
  read and delete what was saved. What could not be saved is listed on the checkpoint. A new
  capability, `checkpoint`, which the `operator` preset holds — so an `operator` key, including
  the one a reachable server issues, can use it once the flags are given. `GET /api/v1` gains
  `checkpoints`: whether they are on for any token, and the folder, store and limits for a
  token holding `checkpoint`. `docs/USAGE.md` §3.5.

- **Going back to a checkpoint.** `POST /api/v1/checkpoints/{id}/restore` makes the folder what
  the checkpoint has, or the part of it named in `paths`, removing what the checkpoint does not
  have. The folder is saved first, so a restore can itself be undone; what could not be saved is
  neither replaced nor removed, and is listed. `"dry_run": true` says what would change and
  changes nothing. It starts only when the server is doing nothing else (`409 not-quiescent`;
  `"stop_processes": true` ends background processes, for a token that holds `exec`), and meanwhile other requests answer
  `503 restoring`. A capability of its own, `checkpoint.restore`, also in the `operator` preset.

### Changed

- **`--log-file` inside `--checkpoint-root` ends startup**, as one inside `--fs-root` does.

- **Library (breaking).** `AppState` has a new field, `checkpoints`, `AuditEvent` has
  `checkpoint_id`, `dry_run`, `written` and `removed`, and the `api::handlers::api_info` handler takes the caller's capabilities.

### Removed

- **Library (breaking).** `security::validation` is gone, with `CommandValidator`,
  `ValidationConfig`, `ValidationError`, `looks_like_injection` and `sanitize_for_display`. The
  server never called any of it, so nothing about which commands it runs changes; withholding
  `exec` is what keeps a token from running them. A host that filtered its own input with it can
  take the module from 0.36.0.

## 0.36.0 — 2026-12-18

### Added

- **`--log-file <FILE>` keeps the log where nothing keeps stderr.** A Windows service and a
  scheduled task discard it, and with it every line that says why a device or a relay
  misbehaved. The file gets the same lines as stderr, for a gateway, a relay and `connect`, and
  rotates to `<FILE>.1` at 64 MiB (`--log-max-bytes`; `0` never rotates). A file that cannot be
  opened, that sits inside `--fs-root`, or that is the audit trail ends startup.

### Changed

- **`execute` returns the control characters a command wrote (breaking).** `output`, `stdout` and
  `stderr` had every control character except tab, CR and LF removed, escape sequences with them,
  and nothing in the response said so: a NUL-separated list (`git ls-files -z`, `find -print0`)
  came back as one joined entry. The same command read through a background process or a WebSocket
  was never changed, and now `execute`, a session's `execute` and a named action agree with them.
  A command that writes colour into a pipe now has its escape sequences in the response; strip them
  before showing the text to a person. Bytes that are not text are still decoded, as before.

- **Library (breaking).** `ExecutionResult::text_output` is the decoded output without the same
  removal. `OutputSanitizer` is unchanged and does it on request.

- **Library (breaking).** `audit::AuditSink::File` holds one private value instead of `path`,
  `max_bytes` and `state`, and `audit::FileState` is gone; build one with `AuditSink::file` or
  `file_with_limit`. `cli::Args` has new fields, `log_file` and `log_max_bytes_raw`, and
  `cli::ArgsError` a new variant, `Requires`.

### Fixed

- **`--log-level trace` no longer writes credentials.** The WebSocket library logs each message
  whole at that level. A relay's log held the enrolment token of every device that attached, and a
  device's log held the key of every request that reached it through a relay. Those lines are now
  left out whatever the filter says. Treat a log written at `trace` by an earlier version, and
  anywhere it was sent, as holding those credentials.

## 0.35.0 — 2026-12-09

### Added

- **The enrolment token can stay off the command line.** `--enroll-token-file <FILE>` reads it from
  a file (surrounding whitespace removed; an empty file is refused), and `SHELL_TUNNEL_ENROLL_TOKEN`
  gives it in the environment. Both work for a relay, a device and `connect`. A flag or the file
  wins over the variable; the flag and the file together are refused. A token given with
  `--enroll-token` is readable by every account that can list processes, which is what a service
  definition used to require. The service examples in `docs/USAGE.md` §2 now use the file and the
  environment.

### Changed

- **A command no longer inherits the server's API key or enrolment token.** A server given its key
  in `SHELL_TUNNEL_API_KEY` passed it on to every command it ran, so a named action or a program
  that prints its environment showed it in its output. `SHELL_TUNNEL_API_KEY` and the new
  `SHELL_TUNNEL_ENROLL_TOKEN` are now removed from the environment of every command, named action
  and background process; a request that sets one of them in its own `env` still gets the value
  it set. This is not a boundary against a caller who can read the server's files: a command
  runs as the server's account, and a token holding `exec` — or `fs.read`, where the file API
  reaches them, which without `--fs-root` is the whole machine — can still read the server's
  environment and the token file. A command that read the server's key from its environment has
  to be given it explicitly.

- **Library (breaking).** `cli::ArgsError` has a new variant, `Unreadable`, and `cli::Args` a new
  field, `enroll_token_file` — an exhaustive `match` or a struct literal stops compiling.
  `cli::parse_args` reads only the command line; `Args::resolve_enroll_token` reads the file and
  the environment, and the binary calls it when it starts serving.

## 0.34.0 — 2026-12-01

### Security

- **A server with authentication off refuses requests a browser makes for another origin.** A
  browser opens a WebSocket to another origin, and sends some POSTs, without asking first, and
  the server did not look at who was asking: a request naming a web page's origin could run
  commands over the WebSocket, run named actions — with parameters, sent as `text/plain` — and
  create sessions. A request whose `Origin` is not the server's own, or whose `Sec-Fetch-Site`
  says it comes from elsewhere (the GET behind an image or a link names no origin), is now
  refused with `403` and recorded. This affects servers without authentication — the default for
  a loopback-bound server; one reached through a tunnel, a relay or a non-loopback address
  always required a key. On earlier versions, run with `--require-auth`. A browser interface on
  another origin that used an unauthenticated server needs `--require-auth` with the key, or
  `--cors-allow-any`; so do a link on another site that opens such a server, and a browser
  interface behind a reverse proxy that rewrites `Host` in front of one.

### Added

- **A response says which limits a command ran under.** `execute` (one-shot and session) and a
  named action's result carry `timeout_secs` and `max_output_bytes` — what was asked for, held to
  the server's range, or the default — and the WebSocket `result` carries `timeout_secs`. A
  request for more than the server gives was clamped with nothing in the answer to say so.

- **Library (breaking).** `ExecuteCommandResponse` has two new fields and `from_result` takes the
  command as well as the result; `WsServerMessage::Result` has a new field.

### Changed

- **Empty commands, multi-line commands on Windows, commands holding a NUL and unusable working
  directories are refused with `422`, and nothing runs.** This covers `execute`, a session's
  execute, the WebSocket `execute` and `POST …/processes`. An empty command reported success. On
  Windows `cmd /c` ran the first line of a command with several and reported success; line breaks
  around a single line are still accepted. A `working_dir` that is missing, not a directory, or on
  Unix cannot be entered answered `500`. Codes are in `docs/USAGE.md` §3. A caller that relied on
  a multi-line command's first line running must send that line alone.

- **Library (breaking).** `ShellTunnelError` and `execution::processes::ProcessError` each gain a
  `Refused` variant, and the executor returns it for the requests above.

### Documentation

- `docs/openapi.json` describes the error bodies the session, `execute` and action routes send:
  `{"code","message"}`, where it named the first field `error`, and plain text rather than JSON
  for a request body that is not valid JSON.

## 0.33.1 — 2026-11-30

### Fixed

- **Windows: commands no longer inherit the server's sockets.** Every process a command started
  was handed the server's listening socket and open connections. While such a process lived — one
  left running on purpose, for instance — a connection the server closed was not seen to close by
  the other side, and after the server exited its port stayed bound, so a restart on the same
  port failed. Fixed by updating `mio` to 1.2.5, which creates sockets non-inheritable. The
  release binaries carry it; a project that builds this crate as a library gets it by updating
  `mio` in its own lockfile.

- **The relay ends a replaced control session that has gone silent** for 90 seconds. It waited
  for the replaced device to close the session, which a device whose path is gone never does. A
  replaced device that is still sending heartbeats is held as before.

- **A device no longer accumulates idle data connections whose path died.** A data connection
  waiting for a request had no end of its own: when the network dropped it without a close — a
  forgotten NAT mapping, for one — it stayed open on the device for the life of the process, and
  reattaching did not close it. A device that reattached repeatedly collected them until it ran
  out of file descriptors, after which it could open no new one and every request to it answered
  `503 no data connection available` until the process was restarted. A waiting connection now
  ends when the attachment that opened it ends. A request already being served is not affected,
  and neither is a connection already carrying a WebSocket. One
  case answers differently: if the device gives up a control connection that the relay still
  considers alive, a request the relay sends on one of those waiting connections before the
  device re-attaches gets `502 device did not answer` without having run. Before, it was served.

- **A request whose body does not arrive is given up on** 120 seconds after its header, the
  relay's own limit on an exchange. The device waited for it without limit.

### Documentation

- `docs/USAGE.md` «Trust model» now says what the shared enrol token allows: its holder can
  attach under the name of a device that is already attached, receive that device's requests —
  `Authorization` header included — and the device it replaced stops. `connect` takes the same
  token. The relay forwards the header without reading it, but the relay and whoever runs it see
  it; the previous wording read as though they could not.

## 0.33.0 — 2026-11-16

### Added

- **A file download is recorded.** Reading left the audit trail empty: a token holding `fs.read`
  could download every file the process could reach and nothing showed it. A `GET` of
  `…/fs/file` that returns content — the whole file or a `Range` — now writes an `fs.read` entry:
  the canonical `file` that was read, the `bytes` the response carried, and `status` (`200`, or
  `206` for a range). Still not recorded, on purpose: `list` and `stat` (metadata — a tool
  walking a tree would fill the trail and rotate real history out of it), `HEAD`, and a request
  that is refused or cannot be satisfied. So a token can still enumerate a tree without a trace;
  what it then downloads is recorded. See `docs/USAGE.md` §4.

- **A request refused by the host check is recorded.** The defence against DNS rebinding
  (`--allow-host`, a loopback-bound server's answer to a request naming any other host) turned
  the request away with `403` and left nothing in the audit trail — the one refusal in that
  family whose whole meaning is «someone tried something». It is now a `denied` entry with
  reason `host-not-allowed:<host>` (the `Host` header the request carried, bounded) and the
  caller's address. At most one entry a minute, with a count of the refusals it stands for: this
  layer is outside the rate limiter and authentication, so an entry each would let anyone who can
  reach the server fill the trail and rotate real history out of it.

- **`/x/<name>/…` carries a WebSocket to the exposed service.** A notebook's kernel channel or a
  model server's realtime endpoint, behind the same key, trail and relay path as the rest of the
  service. The service's own handshake — its `101`, the sub-protocol and extensions it accepted —
  reaches the caller and the connection's bytes then cross untouched in both directions, so the
  service's framing, compression and close behaviour are its own. A service that will not upgrade
  answers with the refusal it gave. One `expose` audit entry per connection (`status` `101`, bytes
  in both directions); it counts as work while open. Through a relay the sub-protocol the service
  chose is not reported back to the caller and no extension is negotiated (the relay answers the
  caller's upgrade before the service has answered). A browser's `WebSocket` cannot send
  `X-Shell-Tunnel-Key` and so cannot open one. See `docs/USAGE.md` §3.4.

- **The audit trail names the caller's address.** `client` existed on every event and no event ever
  filled it. It is now set on every event that names an authenticated caller, and on `denied`
  events: the TCP peer for a request that reached the server directly, and for one that came
  through the relay the address *the relay* saw the caller at. The relay sends it
  (`x-shell-tunnel-relay-client`, replacing any value a caller sent) and a device believes it only
  on a request carrying that device's own relay marker; on any other connection the claim is
  discarded, so a caller cannot write a false address into the trail. Absent from events no
  request caused (`update.*`, a background process ending). Behind a reverse proxy in front of the
  relay the address is the proxy's. See `docs/USAGE.md` §4.

### Fixed

- **A device no longer waits forever on a relay connection that was accepted and never answered.**
  Opening the control connection had no time limit on its WebSocket upgrade or on the relay's
  answer to the enrolment. A network path that kept the TCP connection but lost its state
  (a NAT or firewall forgetting the flow mid-handshake) left the device waiting on it for as
  long as the process ran: no log line, no retry, and every request to the device answered
  `502 device is not connected` until it was restarted. Both steps now end at the same silence
  limit the device already applies to an attached relay (90 s) and the device attaches again.
  Reproduced on Windows and on Linux with a proxy that swallows the connection.

- **Starting a background process no longer holds up everything that reads the process table.**
  The child was spawned while the table's lock was held, and every long-poll for output and the
  thread that drains every running process wait on that lock. Creating a process takes a few
  milliseconds on an idle machine and far longer under load on Windows, so each start stalled
  them for that long; measured on an idle machine a reader was held up to 58 ms behind one. The
  start now takes its place under the cap and lets the lock go before it spawns, so a reader is
  not delayed by it (the same measurement: worst 0.6 ms). The cap is still exact when starts
  overlap.

- **Command output on a Windows whose console code page is not UTF-8 is no longer
  destroyed.** The server read every byte a command wrote as UTF-8, so on a Korean system
  (code page 949) `echo 한글` came back as replacement characters — a loss the caller cannot
  undo, since the original bytes were gone. It also hid the localized text of an error
  (`'x' is not recognized as an internal or external command` in the system's language).
  `output`, `stdout` and `stderr` are now read as UTF-8 where the bytes are UTF-8 and as
  the machine's OEM code page where they are not, run by run, so one output can mix the two.
  The conversion is reported: the execute response (and a background process's output read)
  carries `output_encoding`, e.g. `"cp949"`, when any of it was converted, and omits it
  otherwise. A Windows whose system code page is UTF-8, and every Unix, have no page to fall
  back to and behave as before. See `docs/USAGE.md` §3, *Output text*.

- **A character split by the pipe is no longer sent as two replacement characters** on a
  WebSocket `execute`, in plain UTF-8 as much as in a legacy code page: the halves are
  held until the other arrives, per stream.

### Removed

- **Breaking, library: `api::create_router` and `api::create_router_with_state`.** They built the
  whole route table with no authentication, no rate limit and no host check — a router that runs
  commands for whoever can reach it, exported beside the secure one. The server never used them.
  Use `api::create_secure_router(state, SecurityConfig::development())` for the same thing built
  through the constructor a real server uses (authentication off, rate limit relaxed); it returns
  the router together with its key store and limiter, so take `.0`. Embedding a server that is
  reachable by anyone should use `SecurityConfig::secure()` and a key instead.

- Library: `ExecuteCommandResponse::raw_output` and `with_raw_output`. The field was documented as
  «base64 encoded if binary content detected», no route ever set it, and the bytes it would have
  carried were converted to text lossily; the server's responses never had it.

### Changed

- **A device says, at the default log level, why it could not open a data connection — and
  stops waiting on one that never answers.** Only an HTTP `429` was a `WARN`; every other
  failure to open one (the connection, the TLS handshake, an upgrade the relay refused, an
  attach frame that could not be sent) was `debug`. A device that cannot replace its data
  connections still heartbeats and still reads as attached, while every request to it
  answers `503 no data connection available`, and its log said nothing. The line is
  `could not open a data connection to the relay: <reason>`, once per
  distinct reason a minute with a count of the repeats. A dial that gets no answer from the
  relay now ends after the interval the device already uses for "the relay has stopped
  answering" (it had no bound at all). A failure while *serving* a request stays `debug`:
  a caller that gives up mid-download is routine.

- **The relay says why it closed a data connection instead of pooling it** — a wrong enrol
  token, no device attached under that name, or an attachment that has since been replaced —
  as `refused a data connection from <address>: <reason>`, once per reason a minute. These
  were `debug`.

  Not changed: a device whose pool stays empty does not drop its control connection and
  attach again on its own. The lines above are how to find out why it is empty.

- The relay leg of a WebSocket no longer forwards the caller's `Sec-WebSocket-Extensions` to the
  local server: the relay answers the caller's upgrade without any extension and the device's own
  client does not implement them, so an extension the local server then accepted (compression)
  produced frames nothing on that leg could read, and the connection closed at once.

- Library: `audit::Identity` gained `client` (not serialized) — a literal of it stops compiling —
  and `AuditEvent` gained `with_client_opt`; `security::ClientAddr` and
  `relay::proxy::VIA_RELAY_CLIENT_HEADER` are new. `ExecutionResult` gained `code_page` and
  `ExecuteCommandResponse` `output_encoding`; a literal of either stops compiling. New `output::{decode_output, decodable_len,
  OutputDecoder, Decoded}`. On Windows the build now enables `windows-sys`'s
  `Win32_Globalization` (already compiled for the target; no new crate).

## 0.32.0 — 2026-10-20

### Added

- **`--expose <name>=<url>`: an HTTP service on this machine's loopback, reachable through
  this server at `/x/<name>/…`.** An inference API, a notebook or a dashboard beside a device
  that is reachable only through this server — behind NAT, through a relay — had no way in
  but a second tunnel outside the authorization and the audit trail. Now it is behind the
  same keys, trail and relay path. The key travels in `X-Shell-Tunnel-Key`, so the service's
  own `Authorization` reaches it untouched; the key header never does. Granted by
  `expose:<name>` or `expose:*`. The answer is streamed as the service produces it, and a
  body still streaming holds off an update. Only `http://` on `127.0.0.1`, `[::1]` or
  `localhost` may be exposed, fixed at startup. Every request is recorded as an `expose`
  audit entry. Not in this release: WebSocket upstreams, a key in the path, `https://`
  upstreams. See `docs/USAGE.md` §3.4.

- **`idle_connections` on each device in `GET /relay/v1/devices`** — the data connections it has
  waiting. A device that heartbeats but cannot replace them (its new connections refused by a
  rate limit on a shared outbound address, for one) answers `503 no data connection available`
  while looking attached; this shows it before a caller finds out.

- **`stdin` on the WebSocket `execute` message**, as on `POST /api/v1/execute` since 0.31.0;
  its `result` carries `stdin_written`.

### Changed

- **`operator` does not hold `expose:*`**, the one capability it does not carry. A key scoped
  to `operator` — the default for a key on a reachable server — reaches an exposed service
  only once granted it: `--preset operator --capabilities expose:<name>`. The banner says so
  when the server's keys cannot reach a service it exposes, and its scope line now names
  what `operator` withholds instead of saying nothing is withheld.

- Library: `AuditEvent` gained `expose`, `AppState` `exposes`, `WsClientMessage::Execute`
  `stdin`, `WsServerMessage::Result` `stdin_written` and `relay::registry::DeviceSummary`
  `idle_connections`; a literal of any of them stops compiling.

### Fixed

- **A relay's `429`, and its `502 device is not connected`, reached a caller still sending a
  body as a dropped connection.** They were answered before the body was read, and closing on
  unread bytes makes the operating system reset the connection, which discards the answer: a
  throttled upload through a relay showed up as a socket error (`10053` on Windows) instead of
  a `429` to wait out. A refused body is now read and discarded first, up to 8 MiB and 10
  seconds. The fix is in the relay (and in a device's own limiter, where the body had already
  been read).

- **A `HEAD` request through a relay answered `502`.** A response to `HEAD` declares the length
  of the body its `GET` would carry and sends none; since 0.30.0 a device reads its local
  server's answer as it arrives, read that length as a body still to come, and reported the
  answer cut short when the connection closed. It now ends a `HEAD` response at its headers.
  The fix is in the device.

## 0.31.0 — 2026-10-20

### Added

- **`stdin` on `POST /api/v1/execute` and a session's execute.** The text is written to the
  command's standard input, which is then closed, so a program can hand a command its data
  without putting it on the command line and quoting it. The response's `stdin_written` says
  how much of it the command's stdin accepted. Text only; binary input goes to a background
  process. The input is fed without a thread and without blocking, so a command that never
  reads it, or reads it while writing more output than a pipe holds, cannot stall the server.
  See `docs/USAGE.md` §3.

- **`stdout` and `stderr` on the execute response.** The same text as `output`, split by the
  pipe it came through, so a program can tell a command's result from its diagnostics.
  `output` is unchanged: both streams, in the order they were read. The cap is spent once
  across both, so the two fields together hold exactly what `output` holds.

- **`stream` on WebSocket `output` messages** — `"stdout"` or `"stderr"`.

- **A relay device's `GET /api/v1` names the relay's version** — `relay: {version,
  enrolled_at_ms}`, from the device's last enrolment. A caller could not see it before: the
  relay reports it only to the devices it enrols, and fixes split between a relay and a
  device need both at one version. `version` is `null` for a relay older than 0.28.0.

- **An `execute` audit entry carries `bytes` when the request had `stdin`** — how much the
  command's stdin accepted. The input itself is never recorded.

### Changed

- **A background process's stdin write no longer holds a server thread.** `POST
  /api/v1/processes/{id}/stdin` queues its body, and the server writes it as the pipe takes it.
  The call answers `204` once all of it is in, or `202 {"pending":N}` when its wait (`wait_ms`,
  default and at most 25 s) ends first; the input keeps going in, and the handle's new
  `stdin_pending` says how much is left. At most 4 MiB may be queued (`409 stdin-backlog-full`).
  Concurrent writes are queued in order rather than refused. Before, a write was a blocking
  write on a server thread: a body larger than the pipe, sent to a process that did not read
  it, held that thread for as long as the process ran — and for good, if something the process
  started kept its stdin open.

- **A response a relay device is still sending through the relay holds off its update.** With
  `--follow-relay-updates`, a device restarted once idle — and "idle" counted requests only
  while their handler ran. Since 0.30.0 a device streams a response to the relay after its
  handler has returned, so a restart could cut one off mid-way. The relay client now counts
  the request until its answer is through.

- **Library: `OutputSource::Combined` and `OutputChunk::combined` are removed.** Execution now
  produces `Stdout` and `Stderr` chunks, which the type had carried unused; `Combined` was the
  only variant ever produced and is no longer produced at all. `ExecutionResult` gained
  `stdout`, `stderr` and `stdin_written`, and `Command` gained `stdin`; a struct literal of
  either stops compiling. `ProcessTable::write_stdin` is async and takes a wait; `ProcessInfo`
  gained `stdin_pending` and `ProcessError` `StdinBacklogFull`, `RelayClientConfig` `activity`, and `AppState` `relay` (with
  `AppState::record_relay_enrolment`, which an embedder running its own relay client calls
  to make `GET /api/v1` report the relay).

### Documentation

- `docs/openapi.json`'s execute request schema now lists `env`. It declares
  `additionalProperties: false`, so a client validating against it refused a field the server
  has always accepted.

## 0.30.0 — 2026-10-19

### Added

- **`POST /api/v1/fs/mkdir`, `POST /api/v1/fs/move` and `PUT /api/v1/fs/file`.** Making a
  directory, moving or renaming an entry, and writing a small file no longer need a shell
  command or an upload session. `mkdir` takes `parents` (`mkdir -p`); `move` renames within
  one filesystem (`409 cross-device` otherwise), moves a symlink as the link, and replaces a
  file only with `overwrite`; `PUT` writes a body of up to one upload chunk and renames it
  into place, answering `413 body-too-large` with the `limit` above that. None of them
  replaces a directory, and an upload in flight holds its destination against them (`409
  destination-busy`). All three need `fs.write` and are recorded in the audit trail
  (`fs.mkdir*`, `fs.move*`, `fs.write*`). See `docs/USAGE.md` §3.1.

- **Background processes: `/api/v1/processes`.** Start a command and get an id; read its
  stdout and stderr by offset — waiting up to 25 s for output with `wait_ms` — from any
  connection, for as long as the handle is kept; write its stdin; send `terminate`, `kill`
  or `interrupt` to its process group; `DELETE` ends it. Output is drained by one thread
  for every process, never by a thread per pipe and never from the blocking pool `execute`
  uses. Handles live in memory: kept an hour after exit, at most 64, and stopping the server
  ends every process they started. A running one holds off `--follow-relay-updates`, recorded once as `update.waiting`. All
  routes need `exec`; recorded as `process.start`, `process.exit`, `process.stdin` (byte
  count only), `process.signal` and `process.delete`. See `docs/USAGE.md` §3.3.

### Fixed

- **A device no longer passes a `chunked` answer on still chunk-encoded.** The relay drops
  `transfer-encoding` as a hop-by-hop header, so a local server answering chunked reached a
  relayed caller with the chunk sizes mixed into the body. The device's own routes answer
  with a length, so no relayed caller of this server met it; any local server answering
  chunked would have.
  A local answer cut short is now `502 device sent the request to its local server but got
  no answer`, not the part that arrived under the local server's status.

### Changed

- **The relay passes a device's response on as it arrives.** It used to collect the
  whole body before answering, with 120 seconds for the entire exchange. It now answers
  as soon as the device's first body frame arrives and forwards each later frame as it
  comes, with 120 seconds to that first frame and 120 seconds of silence allowed between
  frames after it — no limit on the total. A response that breaks after its status was
  sent is ended without its terminating chunk, so the caller sees it was cut short. A
  response without `content-length` now reaches the caller chunked.

- **A device sends its local server's answer as it reads it**, to a relay that says it
  streams (`streams_responses`, new in the relay's `enrolled` message; a relay before 0.30.0
  does not send it and still gets the whole answer in one frame, as before). Together with
  the relay change, a response — server-sent events, a long download — reaches a relayed
  caller as it is produced, and **a `GET /api/v1/fs/file` larger than 16 MiB crosses the
  relay whole** instead of being refused `413 response-too-large-for-relay`; a streaming
  relay marks each request with `x-shell-tunnel-relay-streams`, which lifts that refusal.
  An older relay or an older device keeps the ceiling and the `413`.

- **`AuditEvent` gains `process_id`**, set on `process.*` events. An embedder building the
  struct with a literal stops compiling.

- **`AuditEvent` has one more public field, `target`**, set on `fs.move*` events to where
  the entry went. An embedder that builds the struct with a literal rather than
  `AuditEvent::new` stops compiling.
## 0.29.1 — 2026-10-19

### Fixed

- **`DELETE /api/v1/fs/file` no longer takes a filesystem root as its target.** With no
  `--fs-root`, `?path=C:/` on Windows — and, since 0.29.0, `?path=/` on Linux and macOS —
  named the drive itself as the entry to remove: without `recursive` it answered `400
  recursive-required`, and with `recursive=true` it walked the whole drive and removed what it
  could. Such a path is now refused `400 bad-path` before anything is looked at.

## 0.29.0 — 2026-10-19

### Changed

- **`logging::init` takes the filter as an argument** (`init("info")`) instead of reading
  `RUST_LOG`. `logging::try_init()` still reads `RUST_LOG` and is unchanged; an embedder
  calling `init()` stops compiling and either passes its filter or calls `try_init()`.

- **`RelayClientConfig`'s `enrolled` field is now `events`.** It used to carry the device's
  public URL as a `String`; it now carries an `AttachEvent`: `Enrolled { public_url,
  relay_version }` for each successful enrolment, or `Rejected { code }` when the relay
  refuses one. A dial that never reaches the relay still sends nothing. An embedder's
  struct literal stops compiling, and a receiver that read the URL directly now matches on
  `AttachEvent::Enrolled`.

- **The Linux release binaries are statically linked (musl).** Built against the build
  machine's glibc, the `linux-x64` binary needed glibc 2.39 or newer and refused to start on
  Debian 12, RHEL 9 or Ubuntu 22.04 (`GLIBC_2.39 not found`), and on Alpine at all. The
  archive names are unchanged, so `--update` and existing download commands keep working.

- **`AuditEvent` has two more public fields, `from_version` and `to_version`**, set on the
  new `update.*` events and absent from every other line of the trail. An embedder that
  builds the struct with a literal rather than `AuditEvent::new` stops compiling.

### Added

- **`--follow-relay-updates`: a device updates itself to its relay's version.** When the
  relay it attaches to runs a newer version (relays report theirs since 0.28.0), the device
  downloads exactly that release, checks it against the release's `SHA256SUMS` — and on
  Windows its Authenticode signature and publisher — trial-runs it, waits until it has been
  idle for a minute plus a random delay of up to five minutes, then swaps its binary and
  restarts: in place on Linux and macOS, by exiting with the new status **4** on Windows for
  the service manager to restart. The new binary must attach within 90 seconds or the
  previous one is put back. Off by default. Refused at startup where an update could not be
  applied: without `--relay`, with a generated API key, in an executable directory it cannot
  write, or on a Windows service whose failure actions do not restart it. While it swaps,
  every request but `/health` is answered `503` with `Retry-After: 30`. Recorded as
  `update.available`, `update.applying`, `update.applied`, `update.rolled-back` and
  `update.failed`, with new `from_version`/`to_version` fields on the audit event. See
  `docs/USAGE.md`, «Following the relay's version».

- **Releases carry a `SHA256SUMS` file.** It lists the SHA-256 of every release archive
  in the GNU `sha256sum` format (`<hex>  <archive name>`, one bare file name per line),
  so a downloaded archive can be checked with `sha256sum -c SHA256SUMS` before it is
  unpacked or installed.

### Fixed

- **`DELETE /api/v1/fs/file` can name an entry directly under `/`.** With no `--fs-root`
  on Linux or macOS, every such delete (`?path=/srv`) was refused `400 bad-path` "path is
  empty" before the entry was looked at; deeper paths were unaffected, and Windows drive
  paths (`C:/srv`) never were.

- **A command no longer inherits a `RUST_LOG` the server set for itself.** The server
  passed its log level to its logger by writing it into its own `RUST_LOG`, and every
  command `execute`, a session or an action started inherited it — so a Rust tool the
  command ran (`fnm`, anything built on `tracing` or `env_logger`) logged at `info` into
  the command's output, though nobody had set `RUST_LOG`. A `RUST_LOG` the server was
  started with still reaches its commands, unchanged.

## 0.28.0 — 2026-10-16

### Added

- **Keys with their own scope: `security.auth.tokens` in the config file.** Every key
  given with `-k`, `SHELL_TUNNEL_API_KEY` or `api_keys` shares one scope, so a server
  could not hold a person's `operator` key beside a service's `action:*` key. Each entry
  here — `key`, `label`, and a `preset` and/or `capabilities` — keeps its own scope,
  untouched by `--preset`/`--capabilities` and by the reachable-server promotion to
  `operator`. The label is what the audit trail records for that caller. An entry with no
  scope is refused at startup. On a reachable server the banner names each key's scope
  on its own line.

- **A device logs which relay it attached to and that relay's version**
  (`attached to relay <url> (relay version X)`, `INFO`), carried in the relay's enrolment
  reply. Fixes that need both halves at one version could not be checked by whoever runs
  a device; the relay still does not publish its version on `/health`.

### Fixed

- **A device notices a relay connection that went quiet.** It sent heartbeats but never
  looked for their acknowledgements, so on a connection that died without a close — the
  relay's side gone, the device's socket still open — it stayed "attached" until the
  operating system gave up on the socket: 16 minutes and longer, and in one report not at
  all, with callers getting `502 device is not connected` throughout. A device that hears
  nothing from the relay for 90 seconds now reattaches, with a `WARN` saying so.
- **A file-API path the server's account cannot open is no longer explained as being
  outside "the configured root".** `403 path-escapes-root` is also the answer for an
  existing entry the account cannot open (a protected system folder), a link that cannot
  be followed, and a drive that did not answer at startup — with no `--fs-root` at all in
  the first case, where there is no configured root. The code is unchanged; the message
  now names those causes, and `docs/openapi.json` no longer says the code is reachable
  only under `--fs-root`.

### Changed

- **Library: `relay::protocol::RelayMessage::Enrolled` gained `relay_version`**, and
  `relay::registry::Device::signal` returns `SignalRefused` (`Full` / `Closed`) instead of
  handing the message back. Breaking for code that builds `Enrolled` as a literal or
  matched on `TrySendError`; the wire format is additive (an older device ignores the field).
- **Library: `api::SecurityConfig` gained `named_tokens: Vec<NamedToken>`** (built with
  `with_named_token`). Breaking for code that builds the struct as a literal; the
  constructors and `Default` set it empty.

## 0.27.0 — 2026-10-16

### Added

- **Named actions: a token that may run only the commands a machine's owner defined.**
  `--actions <FILE>` reads definitions — an argv per action, with typed parameters —
  and `GET /api/v1/actions` / `POST /api/v1/actions/{id}` serve them. A token granted
  `action:<id>` (or `action:*`) runs those and nothing else; `exec` is not needed and
  not implied. An action runs with no shell, each parameter becomes part of a single
  argument, and its value must be one its type accepts (`enum`, bounded `integer`, or
  `name` — a safe token that cannot be an option or a path step). Every run is recorded
  as an `action` audit event with the accepted parameters; refusals before anything ran
  are `denied` events. A definitions file with any mistake, or a grant of an action it
  does not define, refuses startup. `operator` now holds `action:*`.

### Fixed

- **The binary runs as a Windows service.** It never answered the service control
  manager, which kills a service that does not within 30 seconds, so the `sc.exe`
  recipe in the operating guide registered a service that failed to start with `1053`.
  A process started by the service control manager now reports running, stops on
  `sc.exe stop` (giving a running command five seconds), and reports an ending in an
  error as a failure the recovery actions can restart. Started anywhere else it runs
  exactly as before — no flag is involved. Under a service the working directory is
  the executable's folder rather than `System32`, so relative paths such as
  `--audit-log` resolve there.
- **Files on a mapped network drive are named by the drive letter.** The file API named
  them by the share they resolve to — `UNC/<host>/<share>/…` in `list`, `stat` and upload
  responses — and refused that same name as a request path, so an entry listed under a
  mapped drive could not be fetched by the name it was listed under. They are now named
  `Z:/…`, as they are addressed, and the startup banner names the drive as `Z:\`.

### Changed

- **A device replaced on the relay by another process under its name exits with
  status 3**, not 1 — breaking for a script that matched on 1. Every other ending of a running device is a failure a service
  manager should restart; restarting this one takes the name back and replaces the
  other process in turn. systemd can leave it alone with `RestartPreventExitStatus=3`,
  and a Windows service reports it as a clean stop.
- **A run that ends in an error prints the error in words** (`Error: …`) instead of a
  Rust `Debug` dump of it.
- **Library: `fs::platform::Anchors::reachable` holds `Anchor { name, canonical }`**
  instead of bare canonical paths, so a root keeps the name it is addressed by. Breaking
  for code that reads the field; `canonical` is the value it used to hold.
- **Library: `execution::Command` says how its process is made** — breaking: the
  `command_line` field is replaced by `invocation: Invocation`, which is `Shell(String)` (the platform
  shell, as before; `Command::new` still builds one) or `Argv(Vec<String>)` (run
  directly, built with `Command::argv`).
- **Library: `ShellTunnelError::Superseded { device_name }`** is what the relay client
  returns when another process takes the device's name (it was `Tunnel(String)`).

- **The Windows release binary is Authenticode-signed.** `shell-tunnel.exe` inside
  `shell-tunnel-windows-x64.zip` now carries a timestamped iyulab signature, for which
  `Get-AuthenticodeSignature` reports `Valid`. The release fails rather than ship an
  unsigned Windows binary. The
  Linux and macOS archives are unchanged and still unsigned.

## 0.26.0 — 2026-09-28

### Fixed

- **A device replaced under its own name no longer takes its replacement off the relay
  when it disconnects.** When a second process attached with the same `--device-name` —
  the usual step when moving a device started by hand into a service — the relay routed
  the name to the new process, but ending the old one removed the name outright. The new
  process stayed connected and was never told, so its URL answered `502 device is not
  connected` until it was restarted by hand. The relay now removes an entry only on
  behalf of the connection that holds it. Relay-side.
- **A device the relay dropped for missed heartbeats reattaches.** Its connection used to
  be left open and its heartbeats still acknowledged, so a device whose heartbeats were
  only late stayed unreachable with nothing telling it so. The relay now closes it, and
  the device reconnects as it does after any drop. Relay-side.
- **A data connection the replaced process was still opening no longer joins its
  replacement's pool**, where it would have answered requests addressed to the process
  that replaced it. Needs both sides at 0.26.0; an older device's data connections are
  matched by name, as before.
- **On Windows, a drive that does not answer no longer keeps the server from starting.**
  Enumerating the drives a machine-wide file API reaches opened every drive root before
  the port was bound, and a removable drive with no usable medium, or a network drive
  whose server is gone, could block that open indefinitely — the server printed nothing
  past its version line and never listened. Each drive now gets 3 seconds, all at once; one
  that misses it is left out of the scope, named in the `File API:` banner line and at
  `WARN`, and answered `403` without being touched again.

### Changed

- **A device replaced under its own name exits** (status 1) with `another process attached
  to the relay as '<name>' and now receives this device's requests, so this one has
  stopped`. It used to stay running, connected and unreachable. Two processes that keep
  one name — two services, or a supervisor restarting the one that exited — now take it
  from each other in turn instead of one of them going quiet; the line says so.
- **Relay protocol**: `Enrolled` carries an `attach_id`, which the device echoes in each
  data connection's `Attach`; a `Rejected` with code `superseded` can now arrive mid-session.
  Both fields are optional on the wire, so either side works with the other at 0.25.0 —
  with the older side's behaviour (see `docs/USAGE.md`, *Surviving a reboot*).
- ⚠ Library: `DeviceRegistry::detach` takes the attachment (`&Arc<Device>`) instead of its
  id, `fs::platform::filesystem_anchors` returns an `Anchors` value instead of a `Vec`,
  and `DeviceMessage::Attach` / `RelayMessage::Enrolled` gained a field, so a struct
  literal of either stops compiling.

## 0.25.0 — 2026-09-13

### Fixed

- **A chunked upload through a relay no longer stops every 26 MiB.** Two rate limiters sat
  on the relayed path, both at 100 requests a minute, and both counted every request: the
  relay's, keyed on the caller's address, and the device's own, which sees every relayed
  caller as `127.0.0.1`. At the relay's default 256 KiB chunk that is 26 MiB a minute, and
  the hundredth chunk was refused with `429` — answered before the body had been read, so a
  caller over a real network saw a reset instead of the status. When the caller and the
  device shared an outbound address, the caller's own chunks also filled the bucket the
  device's replacement data connections are checked against, those were refused before
  the enrol token they carry could earn their refund, and every request to the device
  answered `503 no data connection available` until the window slid.

  The relay now refunds a proxied request once an attached device has answered it, unless
  the answer was `401` or `403` — so what accumulates against an address is what the limit
  exists to bound: device-name misses and refused credentials. The device's own limiter
  does not count requests its own relay client replays to it, recognising them by a marker
  generated once per process and stripped before any handler sees it; the relay, which
  still sees each caller's real address, is the limiter that counts. `X-RateLimit-Remaining`
  on a refunded request now reports the count after the refund rather than one below it.
  `docs/USAGE.md` §5 and §8. Each half lives in its own binary: the relay fix in the relay,
  the device fix in the device, and an upload crossing an older one still meets that one's
  ceiling.

- **A device says so when the relay refuses one of its data connections.** It was a `debug`
  line; the control channel's equivalent refusal had warned since 0.19.0. A device starved
  of replacement connections answers `503` for everything and now logs `WARN` with the
  reason and the remedy.

### Changed

- **Two library structs gained a field, for embedders building them by literal.**
  `RateLimitConfig::trusted_hop_token` and `RelayClientConfig::local_hop_token` are the two
  halves of the marker described above; both are `Option<String>` and `None` keeps the old
  behaviour (every request counted, no marker sent). `RateLimitConfig` has a `Default`;
  `RelayClientConfig` does not, so a literal without the new field stops compiling. The
  binary sets both from one value generated at startup — nothing in the CLI or the config
  file names it, and nothing should.

## 0.24.0 — 2026-09-13

### Fixed

- **A request the server refused now reaches the caller, instead of arriving as
  `502 device could not reach its local server`.** A body over a route's limit is refused
  with `413`, an unauthenticated call with `401` — and both were being answered *before* the
  request body had finished arriving. Closing a connection with bytes still unread makes the
  operating system send a reset, and a reset discards whatever the peer has not yet read,
  including the answer just sent. The caller was left with the connecting party's guess at
  why the exchange stopped, which named the wrong thing entirely: the server was up, it had
  been reached, and it had answered.

  Measured over a relay on an idle 16-core host, against a body a route refuses: the `413`
  was lost in **109 of 320 requests**. It is not a rare race — it was near-invisible only
  because the test covering it drove a single-threaded runtime, where the client's read
  happens between its own writes, while the server runs a multi-threaded one. On the runtime
  that actually ships, a third of such refusals were replaced.

  The fix is on the answering side, where the standard puts it (RFC 7230 §6.6) and where the
  HTTP library this server is built on declines to put it by default: request bodies up to
  **8 MiB** are now read off the connection before anything can refuse the request, so no
  refusal is ever answered on top of bytes in flight. Five variants of the opposite fix — on
  the connecting side, watching for an early answer — were measured against the same
  baseline; the best still lost 55 of 320, because that side does not decide the outcome.

- **A `502` from a device now says whether the request was sent.** Three different endings
  reported the same sentence, `device could not reach its local server`, and it was true of
  only one of them: the device had connected and sent the request in the other two, so a
  request that may have been carried out in full was reported as one that never left. That is
  the difference between "nothing happened" and "the outcome is unknown" — the only thing
  that tells a caller whether repeating a request is safe. Those endings now answer
  `device sent the request to its local server but got no answer`.

  A fourth ending said nothing at all: a local server that accepted the connection and closed
  it cleanly produced a `502` with **no body and no content-type**. It now answers the same
  sentence as the others.

- **`Expect: 100-continue` is not a way around this, and it was checked rather than assumed.**
  The server sends `100 Continue` as soon as it sees the header, before the check that would
  refuse the request ever runs, so the body is sent anyway. Recorded because it is the first
  thing this problem suggests.

### Added

- **`DELETE /api/v1/fs/file` reports the uploads still headed into the tree it removed**, as
  `uploads_into_tree`. Under `--fs-root` an upload's staging file sits at the jail root rather
  than beside its destination, so removing a subtree an upload is *landing in* is not refused —
  it succeeds, and the upload's later `complete` recreates the path and puts the file there.
  That is deliberate: the guard's contract is the bytes already written, and those are never in
  the tree under that layout. What was missing is that the response said nothing about it, and
  no other call could have — there is no endpoint that enumerates uploads in flight. A non-zero
  count means the removal is not final. It is a count rather than a list of session ids because
  an id belongs to whoever opened the session.

  On every delete answer that has a body — tree or single entry, preview or removal, `0`
  included, in both layouts. On a single file it counts an upload destined at that exact path.
  It changes no behaviour: nothing that was refused before is refused now, and nothing that
  succeeded fails.

- **`PartialDeleteResult` declares `staging_in_tree`.** The schema had it in `required` and never
  among the properties, so a generator following it produced a type missing a field it was told
  to expect.

### Changed

- **The audit trail records the body-ceiling refusal**, as `denied` with
  `reason: body-over-ceiling`. The guard below sits outside authentication, so a request it
  turns away never reaches the layer that records refusals — the same request was a `401`
  with a trail entry before the guard existed. Without this the trail would have covered
  less while §4 of the operating guide went on claiming exactly what it claimed before.

- **The relay's own over-ceiling refusal says which ceiling refused it.** It was a `413`
  with an empty body — measured against a running relay, `size_download: 0` — on a path where
  a second `413` with a different remedy (the device's route limit) also lives. Its neighbour
  in the same function has named itself since it was written; this was the only refusal there
  that said nothing.

  ⚠ Whether a caller receives it depends on the caller: the relay refuses while the body is
  still arriving, and the reset that follows discards the answer for a client that writes the
  whole body before reading. `curl` and every mainstream library read as they write and get
  it; a naive client sees a dropped connection instead. The operating guide's §10 now says
  so rather than promising a `413`. Reading the oversized body anyway would fix delivery and
  reintroduce exactly the denial of service the ceiling exists to prevent.

- **A request body over 8 MiB is refused with `413 request body exceeds the server's ceiling`
  on every route**, in plain text, before authentication or any other check. Previously such
  a body was refused by whatever route it reached, at that route's own limit. Bodies under
  the ceiling are unaffected: they still meet the same per-route limits, with the same
  answers. The ceiling is the size the chunk-upload route already accepted, so the largest
  body this server will hold has not changed.

### Documentation

- **`docs/USAGE.md` §3.2 and §8 now say what to do when an upload chunk's connection drops
  with no status at all.** The guide covered `504` — ask the session for its offset rather
  than assume the chunk was lost — but a connection reset or aborted mid-`PATCH` has the same
  three possible endings and was not named. It now is, in the same class as `504` and the
  after-the-exchange `502`s: outcome unknown, ask the session. A `503` that follows such a
  drop stays where it was — decided before anything is forwarded, nothing happened.

## 0.23.0 — 2026-09-07

> ⚠ **One behaviour change for an operator running a relay.** The relay now refuses a
> direct-connect request between two devices whose observed addresses cannot reach each
> other, instead of signalling an attempt that cannot succeed. Nothing a caller does
> changes — the request falls back to the relay path exactly as it did — but it falls back
> in about one relay round trip rather than after the several-second punch deadline, and
> the log finally says *why*.

### Changed

- **A relay declines a direct connection it can see will never open.** `shell-tunnel
  connect` asks the relay to introduce it to a device so filesystem traffic can take a
  direct socket instead of the relay's hop. That introduction hands each side the address
  the relay observed the other on — and when one of those addresses is private to its own
  network while the other is outside it, the address is meaningless to the peer receiving
  it. No packet from the outside peer can ever arrive, so the attempt is not unlikely, it
  is impossible, and it was being made again every minute for as long as the process ran.

  The relay is the only party that sees both addresses, so it is the only one that can
  recognise the case. It now answers such a request immediately with
  `DirectUnavailable { reason: "unroutable-peer-address" }` and signals nothing. For a
  caller this shows up as the existing fallback line naming the new reason:

  ```
  INFO connect: direct connect to build-box failed (unroutable-peer-address); using the relay for this request and pausing direct attempts for 60s
  ```

  and, on the relay, one line saying what would have to change, naming both
  devices:

  ```
  INFO relay: declined a direct connection: these two devices are observed on addresses that cannot reach each other. A direct attempt is possible only when this relay sits outside both devices' networks device_id=caller peer_device_id=build-box
  ```

  **What is deliberately not refused**: two devices behind one gateway, which the relay
  observes at the same address. Whether that opens depends on the gateway turning traffic
  back on itself, which the relay cannot see — some do, some do not — and refusing a pair
  that might work is worse than spending the attempt on it. Only the settled impossibility
  is declined.

  Older devices need no change: `reason` has always been an opaque string on the wire, and
  a client that does not know this one logs it and falls back exactly as before.

### Documentation

- **`docs/USAGE.md` §5 named only half the reason a direct connection can be impossible.**
  It described a relay behind a reverse proxy, where every device's observed address
  collapses to the proxy's. The other cause needs no proxy at all and is the more common
  way to arrive there: **a relay placed inside the network of the devices it serves**, which
  is the obvious first place to put one. The section now describes both, and states the
  condition positively — a direct attempt is possible only when the relay sits outside both
  peers' networks, the same requirement a STUN server has and for the same reason.
- **The section that recommends terminating TLS with a reverse proxy now says what that
  costs.** A reader following it would silently lose direct-connect entirely and find out
  only from the known-limitation paragraph much further down, if at all.
- **`README.md` said the direct attempt was "never a thing to configure".** True of
  `connect` itself, misleading about the deployment: where the relay sits decides whether
  the introduction can succeed at all.
- **A performance note in `docs/USAGE.md` §3.1 pointed at "this crate's next release"** for
  a `fs/list` improvement that 0.22.0 had already shipped, so it read as though paging still
  re-walked the whole subtree. Pinned to the release that carried it.

## 0.22.0 — 2026-09-07

> ⚠ **Two behaviour changes for an existing caller.** A relayed `GET /api/v1/fs/file`
> whose response is over the relay's 16 MiB ceiling now answers `413` rather than the
> generic `502` — see *Fixed*. And a caller that reaches a relay-joined device *without*
> crossing the relay is now advertised the plain 4 MiB upload chunk size rather than the
> relay-safe 256 KiB — see *Changed*. Both remain values to read from the create-session
> response rather than assume, which is what they were for.

### Added

- **`shell-tunnel connect`: reach one relay-attached device through a local port.** A third
  CLI mode beside the gateway and the relay. It attaches to a relay, forwards everything
  arriving on a local port to exactly one device by name, and prints the port it bound:

  ```
  shell-tunnel connect --relay https://relay.example.com --enroll-token <secret> --peer build-box
  connect: forwarding http://127.0.0.1:53114/d/build-box/... to build-box
  ```

  The path stays `/d/<device>/…`, so the only thing a caller changes is the base URL. It
  binds loopback and nothing else — `-H/--host` is refused rather than ignored, as are
  `--device-name` and `--tunnel`, none of which mean anything for a process that exists for
  one invocation and publishes nothing. `-p` pins the port if you would rather not read it
  off the banner. It exits on Ctrl-C, or on its own after an hour with nothing forwarded.

  A WebSocket upgrade is refused with `501` rather than forwarded by either route.

- **A direct connection between two attached devices, used for filesystem traffic.** When a
  `connect` process forwards a request to `/api/v1/fs/…`, it first tries to reach the peer
  over a TCP connection the two open to each other at the same moment, coordinated through
  the relay and verified with a certificate fingerprint exchanged over it — never a
  certificate authority, since there is no hostname to verify against. Bytes that succeed
  this way never touch the relay's bandwidth or its per-request deadline.

  The attempt is automatic, needs no port forwarding configured on either side, and fails
  safe: if signaling, the socket open or the TLS handshake does not complete within a few
  seconds, the request falls back to the relay path and direct attempts pause for a minute.
  Whether the open succeeds at all still depends on the NATs and firewalls in between, and
  a relay that itself sits behind a reverse proxy cannot observe an address worth dialling —
  in which case every request simply takes the relay, correctly. Filesystem routes are
  singled out because a relay's body ceiling and per-chunk deadline bind those hardest;
  `/execute` and sessions always take the relay path.

- **The relay tags every request it forwards with the response ceiling it will enforce.**
  `GET /api/v1/fs/file` reads that tag and refuses an oversized whole-file or `Range`
  response *before* touching the disk, rather than reading and sending a file only for the
  relay's own read of the resulting frame to fail afterwards. The tag is absent on a direct
  request, so a direct download is never held to the relay's limit.

- **`GET /api/v1/sessions` carries `execution_count` and `last_exit_code`.** The per-session
  detail view had both; the list view had neither, so learning either one about several
  sessions meant a request per session. They are the same values the detail handler reads
  off the same in-memory session the list handler was already iterating. `last_exit_code`
  is omitted rather than sent as `null` before any command has run, matching the detail
  view — a caller treating "field absent" as "unknown" would otherwise get a false reading.

### Changed

- **The upload chunk size is a property of the request, not of the device.** A relay-joined
  device advertised its smaller, deadline-safe 256 KiB chunk size to *every* caller,
  including one that had reached it directly and was therefore never subject to the relay's
  per-request deadline that size exists to clear. The size a request is told, and held to,
  is now decided from whether that request actually crossed the relay.

  A request that crossed a relay is still told `262144`. A direct one — including over a
  direct-connect socket to a relay-joined device — is told the plain `4194304`.
  `--fs-chunk-size` continues to override both to the same explicit value. When the two
  differ, the startup banner now names both under `File API:`, so a deployment that hands
  out different numbers by path says so rather than leaving it to be found in a response.

- **A `connect` process reports a lost direct route at the default log level.** The fallback
  to the relay always succeeds, so nothing failed and nothing was going to be noticed — but
  the fast path being gone is exactly the thing an operator investigating a slowdown needs,
  and it was only visible at `debug`. Each of the three ways a direct attempt is given up on
  now says so at `info`, naming the peer and how long direct is paused. Requests arriving
  *during* that pause stay silent deliberately: one line per request would repeat what the
  pause already announced.

### Fixed

- **A relayed response over the frame limit answered `502`, not `413`.** The relay carries a
  device's whole response body in one WebSocket frame, and a body over the declared 16 MiB
  ceiling fails that frame's read. Every read failure, whatever the cause, was folded into
  one generic `502 device did not answer` — technically true and actively misdirecting: it
  reads as "the device is unreachable" when the condition is a fixed, known-in-advance size
  ceiling, and it put a read-only `GET` in the same "the exchange may have partly run, do
  not blindly retry" bucket as a genuine mid-command failure.

  A response over the limit now answers `413` and names the ceiling in the body; every other
  read failure still answers `502` unchanged. The two ends run different major versions of
  the same WebSocket library, so the too-large error cannot be named as a type here — its
  `Display` text is stable across both, and that is what the relay matches on.

- **`GET /api/v1/fs/list` re-walked and re-sorted the whole tree for every page.** The
  response was bounded by `limit`; the work behind it was not. Page cost tracked total tree
  size regardless of page size — measured beforehand, a 20,200-entry tree cost roughly the
  same per page whether `limit` was 1 or 10000, and paging through it at the default
  `limit=1000` walked and sorted the same tree once per page. Memory behaved the same way: a
  single page over a 200,000-entry tree held 93 MB whatever the page size.

  A page now opens only the directories on the way to the cursor plus those a returned entry
  turns out to be, keeping a frontier ordered by full relative path rather than buffering
  and sorting afterwards. Full-path order is not directory-first order — `a/b` falls between
  `a.txt` and `a0` — so the frontier is what keeps that interleave right without holding a
  subtree in memory to sort it.

- **Relay signaling could block a device's own heartbeats.** Cross-device coordination shared
  the path a device's control channel uses to keep itself alive, so a device could be judged
  unresponsive while it was in fact only waiting.

- **`docs/USAGE.md` described a `WebSocket` upgrade over `connect` as both always relayed and
  always refused**, and its `501` body named an unshipped state of the code rather than what
  a caller can do instead. Also corrected: a reference to a section that does not exist, and
  a sentence that presented three log lines as a count of requests that took the slow path.

## 0.21.2 — 2026-08-14

### Fixed

- **A pooled data connection that sat idle long enough could be silently dropped by a NAT,
  firewall, or reverse proxy between a device and its relay — and nothing found out until a
  real request tried to use it, failing with `502 device did not answer`.** The control
  channel already defends against exactly this with a 30-second heartbeat, sized to stay
  under the ~60s idle-close default those intermediaries commonly use; nothing did the same
  for the four connections a device keeps parked in its data pool, because nothing on the
  relay's side was reading them while idle for a heartbeat to even reach. The relay now
  closes and replaces every pooled connection on a fixed 25-second sweep instead
  (`RelayConfig::pool_recycle_interval`), which bounds a connection's maximum possible age at
  the sweep interval itself rather than detecting staleness after a request has already
  failed on it. `docs/USAGE.md` §"What decides how fast a relayed request is" describes it.

## 0.21.1 — 2026-08-07

### Added

- **Two startup signals for defaults that were being reversed in silence.** A server started
  with `--kill-orphans` now says so under an `Orphans:` heading; a relay started with
  `--no-rate-limit` now warns that its enrol token can be guessed at line speed. Both were
  invisible: a device running with `--kill-orphans` printed a banner not one byte different
  from one running without it, even though the flag reverses what `--help` promises, and a
  relay dropped its brute-force defence without a word — while a *device* given the same flag
  had always warned. Neither prints anything when the default is in force; the deviation is
  the signal, as it already is for the generated key and the upload chunk size.

### Documentation

- **Two statements about a hung-up caller described one path and were false on the other.**
  `docs/USAGE.md` said a disconnect leaves `running` reading `false` while the command
  finishes, and that a command whose caller hangs up is not recorded — the second marked
  "measured, not read off the code". Both measurements were taken against a directly reached
  server. Over a relay neither holds: the device replays each request to its own listener and
  reads that response to the end, so nothing tells it the caller went away, `running` stays
  `true` for the command's full length, and the execute *is* recorded, with the session's
  `execution_count` rising as though nothing had happened.

  Rather than restating either as a more careful universal — three attempts at that in 0.14.0
  produced three false sentences — `running` is now defined once, as tracking the command, and
  the two situations that look otherwise are enumerated beside it: a disconnect, whose effect
  depends on the path, and a WebSocket consumer reading slowly, which sees `running: false`
  and `execution_count: 0` together while frames are still arriving. `docs/openapi.json` and
  the `BusySession` doc comment carry the same split.

- **The generated TLS certificate never expires, and that is now written down.** `--tls-self-signed`
  takes the certificate library's default validity — 1975-01-01 to 4096-01-01, measured on a
  generated pair — while every other parameter of that certificate is chosen deliberately. It
  does not matter on the trust path this product advertises, since fingerprint pinning does not
  consult dates, and the verifiers tested against `--relay-ca` accept it. What it does mean is
  that nothing ever prompts a key rotation, on a pair that is reused across restarts by design.
  The period is unchanged: shortening it would make the fingerprint change — and so break every
  attached device's join line — into a scheduled event, which is a decision for whoever runs a
  fleet. `docs/USAGE.md` §5 and the `ensure_self_signed` doc comment now say all of this instead
  of leaving it to be discovered.

- **`fs/list`'s `limit` bounds the response, not the work — now said so.** Every page walks and
  sorts everything under `path` before slicing out its slice, so a page costs what the tree
  costs however small the page is: measured, 93 MB and 1.3 s for `limit=1` and `limit=10000`
  alike on a 200,000-entry tree, against 28 MB and 0.27 s on a 50,000-entry one. Paging right
  through therefore costs *more* the smaller the pages are, which is the opposite of the usual
  advice and easy to diagnose backwards. The `hash` parameter's note — that hashing is per page
  rather than per tree — is true and read as though the page discipline bounded the work in
  general; it now says which part it is about. The memory is a per-request spike, fully
  released, but it is unbounded in the tree and concurrent listings add up.

- **`timeout_secs` is clamped rather than refused, but not below zero.** A negative value is
  `422`, since the field is an unsigned integer and never becomes a number the clamp could
  see. To a consumer reading `minimum: 1` off the schema, `-1` and `0` are equally out of
  range and only one of them is clamped; that boundary is now stated in `docs/USAGE.md` and in
  both `timeout_secs` descriptions in `docs/openapi.json`.

### Fixed

- **The relay's published 16 MiB response ceiling was a dependency's default, not a value this
  crate set.** `docs/USAGE.md` names it in two places and `fs/file` tells relayed callers to
  use `Range` because of it, while the number itself came from `tungstenite`'s default
  `max_frame_size`, which nothing here declared. A version bump could have moved a published
  contract with nothing failing — not a test, not a build, only a caller meeting a different
  limit in production. It is now `relay::MAX_RELAY_FRAME`, set explicitly on both ends of the
  data connection, and a test holds the constant and the documents that quote it to the same
  number. The value is unchanged.

- **A session whose WebSocket consumer stopped reading was never reclaimed.** The guard that
  marks a session busy spanned the delivery of the command's output as well as the command
  itself. Delivery is bounded by nothing: a consumer that stops reading parks the handler
  mid-send, so the session went on reporting `running: true` after its command had already
  been killed at its own deadline — measured at 75 seconds on a command that died at 5, ending
  when the consumer came back rather than at any deadline. The idle sweep skips sessions that
  report a command running, on the grounds that a command's deadline bounds how long that can
  last, so such a session was never swept at all. The guard now follows the command.

  Two consequences worth knowing before upgrading. A consumer polling `GET
  /api/v1/sessions/{id}` while it reads slowly will now see `running: false` where it saw
  `true`, because output is still being delivered after the command is over. And the command
  itself was never the problem — it died on time throughout; only the bookkeeping outlived it.

  This bounds the session, not the socket. A consumer that never reads again still holds the
  connection open: there is no WebSocket idle timeout, which is a separate open item.

## 0.21.0 — 2026-08-07

> ⚠ **One behaviour change for an existing caller**: a `timeout_secs` above 300 now ends
> at 300 rather than running for as long as it asked. The range was published in
> `docs/openapi.json` from the day the route existed and nothing enforced it — see *Fixed*.

### Added

- **`CONTRIBUTING.md`.** The three commands CI actually gates on — `cargo fmt --all -- --check`,
  `cargo test-all`, `cargo clippy-all` — were written down only in a file that is not committed,
  so they did not reach anyone who cloned the repository. The first is the one that gets
  forgotten, because the other two have cargo aliases and it cannot have one.

  It also records why `cargo test-all` is not `cargo test --all`: with `default = []` the
  feature-gated suites compile to zero tests, so they do not fail, they stop existing, and the
  run still reports `ok`.

- **CI now runs the default build's tests, not just its build.** Every other job enables
  `relay-client,tls`, so a test that only compiles with a feature could sit red in the default
  build indefinitely while all three OS jobs stayed green. One did. No new job — one step on the
  existing MSRV runner, since what is being caught is "does this run without features", not
  portability.

- **`--kill-orphans`: end whatever a command leaves running when the command ends.** Off by
  default, which is exactly what the server did before — a command that starts a daemon on
  purpose still gets to keep it, and no existing deployment changes behaviour by upgrading.

  With the flag set, the command's descendants are ended on every exit path, the timeout
  branch included. Output the background process had already written is still collected;
  what it would have written after being killed is not. The two behaviours are both
  legitimate and only the operator knows which applies — a machine used to *launch* services
  wants the default, a machine running throwaway or untrusted commands wants the flag.

  There is deliberately no per-request form. Whether a process may outlive a request is a
  property of the machine, not of the request, so the same command line means the same thing
  whoever sends it. Library consumers opt in with `CommandExecutor::kill_orphans`.

### Changed

- **The audit trail now rotates by default, at 64 MiB.** It was unbounded, and it is on by
  default whenever the server is reachable — so a long-running device accumulated one line
  per execution forever. Filling the disk is a distinct way to take a server down from
  running out of memory, and it is self-defeating: a trail that fills the disk stops
  recording, so "keep everything" kept nothing past that point.

  One generation is kept beside the live file, so a trail bounds itself at 128 MiB on disk.
  At the size an entry actually is — around 200 bytes — that retains on the order of 670,000
  entries.

  **`--audit-max-bytes 0` restores the old behaviour** for an operator who would rather keep
  everything and manage the size themselves. Zero means "never rotate" rather than "rotate at
  zero bytes", which would keep nothing.

  Library consumers are unaffected: `AuditSink::file` is still unbounded, and the default is
  applied by the binary.

- **Terminating a command's process tree no longer spawns a process to do it.** On Windows
  the kill ran `taskkill /T /F /PID`, so ending a process cost a full process spawn — and
  on a machine with a filter driver attached that is not a rounding error: 238 ms measured
  on a quiet workstation, 6.12 s on the same machine while it was busy, over 28 s under a
  parallel build. That latency sat inside the response time of every command that reached
  its `timeout_secs` deadline.

  The child and its descendants are now held in a job object, and the kill is
  `TerminateJobObject` — one system call, measured at 0.097 ms against the identical
  children in the same session. Unix is unchanged: it already signalled the process group
  with one call. The two are now one type rather than a pair of free functions, which also
  removes a hazard the old path carried — it identified the tree by pid, and a pid can be
  recycled once the child exits.

  **What did not change: a command that leaves a background process running still leaves
  it running.** The job is created without `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so
  membership does not shorten any member's life, and the kill still happens only on the
  timeout path. Only its cost changed.

### Fixed

- **A shell session left behind was never reclaimed.** `SessionStore` had no TTL, no cap
  and no sweeper, and its own `remove_matching` had no caller outside tests — so a client
  that created sessions and never `DELETE`d them accumulated them for as long as the
  process ran. Upload sessions have had a periodic sweep against an hour's TTL since they
  were introduced; shell sessions simply had no equivalent.

  A session idle for an hour is now swept and answers `404` thereafter, with a
  `session.expired` entry in the audit trail — sweeping silently would make an abandoned
  session indistinguishable from one its client deleted. The sweep runs on the same
  periodic task as the upload sweep, so an idle server reclaims them too.

  **A session with a command running in it is never swept**, whatever its `idle_seconds`
  reads. That clock is advanced when a command starts and when it ends and not in between,
  so a session mid-command looks exactly as idle as an abandoned one; the state is what
  parts them. Only running a command restarts the clock — reading a session's status does
  not, which is what `idle_seconds` has always meant. A consumer that holds a session open
  across gaps longer than an hour without executing anything will find it gone.

  Per-session cost is small (measured: 3000 sessions for about 2.3 MB), so this is
  unbounded growth rather than a fast leak.

- **`timeout_secs` is now bounded by the range the API reference has always declared.**
  `docs/openapi.json` has carried `"minimum": 1, "maximum": 300` on that field since the
  route existed, and nothing enforced either. `timeout_secs: 999999999` was accepted and
  honoured — one caller could hold a blocking thread for decades while the published
  reference said the maximum was five minutes. At the other end, `timeout_secs: 0` was
  taken literally as a deadline that had already passed, so the command was killed on the
  control loop's first pass having run nothing at all, and the caller got
  `timed_out: true` for a command that never started.

  Values are **clamped, not refused**, which is the shape `max_output_bytes` already uses:
  a larger value asks for as long as possible and gets 300, a zero asks for the shortest
  timeout there is and gets 1. `timed_out` and `duration_ms` report what actually happened
  either way. The same range now applies over the WebSocket, whose `timeout_secs` carried
  no declared bounds at all.

  The deadline is computed in exactly one place (`Command::effective_timeout`). It had
  been worked out twice — once to time the command out and once to decide when a stalled
  streaming consumer stops being waited on — and clamping only the first would have killed
  a command at the ceiling while still feeding its stream for the hours originally asked
  for.

  **This can change behaviour for a caller who was relying on the unenforced range**: a
  request for longer than 300 seconds now ends at 300 with `timed_out: true`. That is the
  reference being made true rather than a new limit being invented, but it is a behaviour
  change and is called out here for that reason.

  **Library consumers are subject to it too, not only HTTP callers.** The bound lives in
  the executor, so `Command::new(…).timeout(Duration::from_secs(3600))` and
  `execute_with_timeout(…, Duration::from_secs(600))` are capped at 300 seconds exactly as
  a `timeout_secs` of 3600 is — there is no path that runs a command under an unbounded
  deadline. `Command::timeout` still records what was asked for; `Command::effective_timeout`
  reports what will be enforced, and `MIN_TIMEOUT`/`MAX_TIMEOUT` are exported beside
  `DEFAULT_TIMEOUT` so a consumer can check before calling rather than discovering it from
  a `timed_out` result.

- **A command that left a background process behind leaked a thread and a pipe handle,
  every time, for the life of the server.** Each execution attended its two output pipes
  with a dedicated thread doing a blocking `read()`. Such a thread ends only at EOF, and
  EOF needs *every* holder of the write end to close it — so a grandchild that inherited
  those pipes (a daemon, a watcher, anything started in the background) held them open
  for as long as it ran, and the thread blocked forever. Nothing joined those threads,
  so nothing noticed.

  Measured on Windows before the fix: 30 such commands took a server from 21 threads and
  81 handles to 52 and 122, with no path back short of killing the background process.
  Two threads per command rather than one when the background process was quiet on both
  pipes — the common case, since a daemon usually redirects its own output. Commands that
  leave nothing running were never affected: 30 of those moved the figures not at all.

  The pipes are now drained without blocking, from the control loop that already enforces
  the timeout — `PeekNamedPipe` on Windows, `O_NONBLOCK` on Unix — so there is no thread
  to leak and the loop can close its read ends and move on. After the fix the same 30
  commands leave both figures where they started. No new dependency: the one Windows call
  is declared directly.

  **What has not changed:** a background process a command started is still left running.
  Only a timeout kills a process tree; a command that exits on its own has nothing killed
  for it, and that is deliberate — deciding to kill what a caller deliberately started is
  a product question, not a leak fix. What is fixed is narrower and is the part that
  belongs to this server: **its own resources are released either way.**

### Documentation

- **WebSocket connection lifetime is now written down, and it was measured rather than read.**
  `docs/USAGE.md` said nothing about it while listing a `ping`/`pong` message pair, which reads
  as liveness management the server does not do: it answers a ping it is sent and never sends
  one, and there is no inactivity deadline. What it does *not* mean is that abandoned
  connections pile up — 600 connections opened and dropped in batches of 50 left the server's
  handle count identical from the second batch to the twelfth. The case with no measurement is
  the one with no TCP signal either, a network path that dies silently.

- Two documentation sentences promised more than the code delivers, and are now conditional.
  `docs/USAGE.md` §3 and the `total_bytes` description in `docs/openapi.json` both said a
  streaming consumer receives every chunk. It holds for a consumer that keeps reading; one
  that stops reading while its command runs on can miss chunks produced after that command's
  timeout has passed, which 0.20.0 recorded as the price of removing a stall. The same
  sentence was corrected in §4 at the time; these two were missed.

- `docs/USAGE.md` §3 now states what happens to a process a command leaves running, which
  nothing said before.

## 0.20.0 — 2026-08-05

> ⚠ **Breaking for HTTP callers**, not only for library consumers. The HTTP changes are
> to the session routes; `/execute`, streaming, and the filesystem API are untouched.
> The PTY removal below is breaking for library consumers only — it changes no endpoint,
> no response body, and no CLI flag.

### Removed

- **The `pty` module is gone, and with it the `portable-pty` dependency.**
  `NativePty`, `PtySize`, `PtyHandle`, `AsyncPtyReader`, `AsyncPtyWriter` and
  `default_shell` are no longer exported. The crate has run commands through pipes
  since execution moved off the PTY layer; nothing on any execute path called this
  module afterwards, so it was a published API over code the product itself did not
  use — including a `default_shell()` returning `powershell.exe` / `$SHELL`, which is
  not the shell anything here runs. A command has been executed by `cmd /c` on Windows
  and `/bin/sh -c` elsewhere throughout.

  **If you depended on it**: `NativePty`, `PtySize`, `PtyHandle` and `default_shell` were a
  thin layer over `portable-pty`, so depend on that directly. `AsyncPtyReader` and
  `AsyncPtyWriter` were not — they were this crate's own `spawn_blocking` adapters bridging
  a blocking PTY handle to tokio, and they have no upstream equivalent to swap to. Nothing
  else here changes: no endpoint, no response field, no flag.

  A feature that genuinely needs a terminal brings a PTY layer back deliberately.
  Keeping this one exported meant advertising terminal control the gateway does not
  perform.

- **Three `#[ignore]`d tests came off the shelf rather than being deleted.**
  `test_execute_simple_echo`, `test_execute_with_timeout` and `test_execute_oneshot`
  were skipped as "requires PTY execution". They did not: all three passed on the
  first run once the label was questioned, and they now run on every platform in CI.
  No `#[ignore]`d test remains in the tree.

### Changed

- **`POST /api/v1/sessions` takes no fields.** It used to accept `shell`,
  `working_dir` and `env`. None of the three ever reached a command: a session's
  execute consults the session only for whether it may run, and builds the command
  from the execute request alone. A session created with a `working_dir` ran `cd`
  in the server's own directory; one created with an `env` ran with none of those
  variables set. Sending any of them now answers `422` naming the field, rather
  than accepting it and dropping it. The body may be omitted entirely.

  They are removed rather than wired up because where a command runs is a
  per-execute decision, and `working_dir` and `env` on the execute request already
  carry it — those do take effect and always did.

- **Session status reports `running` instead of `state` and `working_dir`.**
  `state` published a four-value internal enum (`Created`/`Active`/`Idle`/
  `Terminated`) of which two values this API can never return: a session is moved
  past `Created` before the create response is written, and removed from the store
  in the same request that marks it `Terminated`. `working_dir` echoed back what
  creation was given, unchanged, for a directory nothing ran in.

  `running` is the one fact neither `idle_seconds` nor the caller can derive: the
  clock is touched when a command *starts* as well as when it ends, so a session
  thirty seconds into a build and one idle for thirty seconds report the same
  `idle_seconds`. Keeping the enum out of the contract also means a state can be
  added without breaking a caller. `GET /api/v1/sessions` reports the same field
  per entry.

- **Library:** `SessionConfig` and `StateProbe` are gone, `SessionStore::create`
  takes no argument, and `SessionContext` no longer carries a working directory or
  an environment. `StateProbe` existed to recover shell state from a persistent
  shell this product does not keep; nothing called it.

### Fixed

- **A caller that hangs up mid-command no longer leaves the session reporting it
  forever.** A session's execute marked the session busy, awaited the command, and
  marked it idle again — but a caller that disconnects before its response is written
  has the handler's future dropped at that await, so the second half never ran. The
  session stayed busy indefinitely: measured at 44.7 s after the caller of a
  nine-second command vanished, and it would not have recovered on its own. The pair
  is now a guard whose destructor restores the session, which covers cancellation as
  well as every ordinary way out.

- **A consumer that stops reading its stream can now miss chunks, and that is the
  price of the fix below.** Forwarding waits while the channel is full only until the
  command's own deadline; past it, chunks are dropped rather than allowed to hold the
  command open. A consumer that keeps reading is unaffected, and `total_bytes` still
  counts everything the command produced — which is how a short stream is told from a
  quiet command. Measured at 2 KB of 1 MB for a consumer that read nothing until three
  seconds into a two-second command. The audit section's note on streaming said such a
  consumer receives every chunk; it now says under what condition.

- **A streaming consumer that stops reading can no longer stop a command's timeout
  from being enforced.** Output is handed to a WebSocket over a bounded channel, from
  inside the same loop that watches the deadline and reaps the child. A handler that
  stopped receiving without dropping its receiver therefore parked that loop once the
  channel filled: the command ran past its own timeout, its child was never killed,
  and a blocking thread was held for good. Both WebSocket handlers now release the
  receiver as soon as they stop reading, and forwarding gives up on its own once the
  command's deadline has passed — enforcing the timeout is this crate's job, not
  something each consumer has to re-earn.

- **A command driven over a session's WebSocket now counts as running in that session.**
  `/api/v1/sessions/{id}/ws` verifies the session at connect and then hands the command
  straight to the executor, bypassing the one place session state is touched. So a
  session streaming a build reported `running: false` for its whole duration, and its
  idle clock kept running — which, with `running` newly documented as "whether a command
  is running in this session right now", would have been a fresh way for that sentence to
  be false. The socket path now marks the session busy and idle again on every way out,
  including the ones that never reach the executor.

- **The audit section no longer claims every execution is recorded.** It said the trail
  carries "every execution"; a command whose caller hangs up before its result is
  handled writes no entry at all, and it did run. Measured against a running server:
  one completed `/execute` wrote its entry, an identical one abandoned after a second
  left the trail unchanged twelve seconds later. §4 now names this alongside the three
  gaps it already named, and says why it is the one to weigh — in a trail, "no entry"
  and "never ran" look the same.

- **The documentation no longer tells callers to use session fields that do nothing.**
  `docs/USAGE.md` named per-session `working_dir` and `env` as what a session gives
  you and said to use `working_dir` rather than a leading `cd`; following that ran
  the command in the server's directory with no variables set, and reported success.
  `docs/openapi.json` described the same two as taking effect and called the echoed
  `working_dir` the "current working directory". `shell` had been corrected earlier
  and its neighbours had not, which made the rest of the paragraph read as checked.

## 0.19.0 — 2026-08-04

> ⚠ **A minor bump rather than a patch, because of the breaking library changes**
> listed under *Changed*. HTTP callers need no change.

### Added

- **`GET /relay/v1/devices` reports how long each device has been taking to answer.**
  Four fields per device — `exchanges`, `last_exchange_ms`, `mean_exchange_ms`,
  `slowest_exchange_ms` — so a slow relayed request can be attributed without guessing.
  They appear only once a device has answered something; a device nothing has called
  reports none of them rather than zero, which would read as answering instantly. What one
  measurement covers is stated rather than implied: transfer *and* the device's own
  processing together, which the relay cannot separate, with the wait for a free
  connection excluded and failures counted. Reached with the enrol token, as the rest of
  that endpoint is. This replaces a request for an endpoint echoing arbitrary bytes, which
  was declined — it would have been an unauthenticated bandwidth amplifier.

### Fixed

- **A `429` that crossed a relay no longer claims the caller has requests to spare.**
  Two rate limiters sit in series on the proxied path, and the middleware overwrote
  whatever the response already carried — so a refusal from a device with an empty
  bucket arrived stamped with the *relay's* spare budget, up to `X-RateLimit-Remaining: 92`
  beside a `429`. A consumer pacing itself by that header reads a refusal as room to
  continue. The device's headers are now kept where it sent them, and the relay fills
  them in only where the device sent none. Nor is a count added to a `429` that is not a
  rate limit at all — `too-many-uploads` carries no limiter headers, and the limiter that
  *allowed* the request has no spare capacity to claim on somebody else's refusal.
  `Retry-After` was correct all along and is unchanged. §5 of the operating guide states
  which set of headers arrives in each case.
- **A mismatched `--relay-fingerprint` now names the fingerprint.** Pinning worked; the
  diagnostic said nothing. A wrong value produced `cannot reach relay: IO error: invalid
  peer certificate: ApplicationVerificationFailure` — four wrappings ending in a library's
  enum name, never once saying `fingerprint`, and opening with a phrase that sends an
  operator to firewalls and DNS for a relay that answered and offered its certificate. The
  failure now names the flag, prints the pinned value beside the one the relay actually
  sent, says where to copy the current one from, and says that retrying does not help until
  the pin or that certificate changes. §8 of the operating guide gained the row: it listed
  both `--relay-ca` failures and neither of the fingerprint path's, which is the one the
  banner recommends. A dial failure is explained in full once and then referred to by its
  first line: these explanations are paragraphs, a device that cannot attach retries
  forever, and the first live run of the new one produced 47 log lines in six seconds.

- **The `Reachable:` banner no longer presents `operator` as a boundary it is not.** It
  read `tokens are scoped to \`operator\`, not wildcard` under the reachability label, which
  says *reachable now, but narrowed in exchange*. Nothing was narrowed: `operator` holds
  all five capabilities this version defines, so a token scoped to it meets no `403` on any
  route that exists — confirmed by issuing one and walking them. The banner now names the
  capabilities a token actually holds, and where they cover everything, says outright that
  nothing is withheld today. A scope that genuinely narrows, such as `file-read`, does not
  carry that line.

- **An unauthenticated gateway now says so when it can see it is behind a proxy.** Which
  posture a gateway takes is read from its bind address, so a reverse proxy — the
  arrangement its own TLS error message tells an operator to set up — leaves it treating
  itself as local, with authentication off and no audit trail, while being reachable from
  wherever the proxy is. Every request arrives from `127.0.0.1`, so nothing in the bind
  address can reveal it. The first request carrying `X-Forwarded-For`, `X-Real-IP` or
  `Forwarded` now draws a one-time warning naming what is at stake and what to restart
  with. It remains a warning and refuses nothing: the headers are forgeable, and forging
  them only makes the server warn about itself. A proxy that passes none of them leaves no
  evidence and draws no warning — the documented `--require-auth` is still the thing to do,
  not something this replaces. **The default is unchanged**: loopback still means no auth,
  because trading that away is a product decision rather than a bug fix.

- **Public traffic can no longer starve a device off the relay it shares an address with.**
  The relay's per-address limit exists to stop an enrolment token being guessed at line
  speed, but the same bucket also counted the data connections an already-enrolled device
  opens — and since the relay has a device open a fresh one for every proxied request, the
  device's share of that budget was set by whoever called it. Load on an address could
  therefore refuse the enrolments of a device on that address, which is the ordinary case
  when a relay and its devices sit behind one outbound address; it happened, and the device
  backed off in silence. A device's connections are now charged and then **refunded once it
  has proven the enrol token**, so only failed and abandoned attempts accumulate. A guess is
  still charged, so the defence the limit was written for is unchanged.
- **A device refused with `429` says so, and says it will recover.** It reported
  `cannot reach relay: … HTTP error: 429`, which sends an operator to firewalls and DNS for
  a relay that is up and answering. A refusal carrying an HTTP status now reads as a
  refusal rather than a failure to connect, and the `429` case additionally names rate
  limiting as the cause and says the retry recovers on its own.
- **A server started with `--no-rate-limit` no longer advertises a rate limit.**
  It answered `X-RateLimit-Limit: 100 / X-RateLimit-Remaining: 100` on every response —
  a budget nothing was counting, with the remaining count frozen at full forever. A
  client that throttles itself by the header held itself to a limit that did not exist.
  No `X-RateLimit-*` header is sent when limiting is off.
- **Writing the audit trail no longer runs on a runtime worker.** `AuditSink::record`
  opens, writes and flushes a file. The filesystem handlers already threaded that into the
  `spawn_blocking` bodies they were running in, so a slow disk could not starve the pool
  that also serves `/health` and the accept loop — but the execute, WebSocket and
  denial paths have no blocking body of their own and called it from the runtime thread,
  which is the case a trail on a network share or a busy disk turns into stalled unrelated
  requests. Those six call sites now go through a new `AuditSink::record_async`, which is
  awaited rather than detached: the entry still lands before the response, because a trail
  that drops its last entries under load is untrustworthy exactly where it is load-bearing.
  With no trail configured the hop is skipped entirely. What is recorded, and in what
  order, is unchanged.
- **An upload stopped by a Windows disk quota now answers `507`, not `500`.** A quota is
  exhausted with the volume itself far from full, and that case had a counterpart on Unix
  (`EDQUOT`) and none on Windows — so the one answer a client can act on, "free something
  up and retry", arrived as "the server has a bug, file a report". `ERROR_DISK_QUOTA_EXCEEDED`
  now reads as out-of-space alongside the two full-volume codes. `ERROR_NOT_ENOUGH_QUOTA`
  deliberately does not: despite the name it reports a process memory quota, which freeing
  disk space does not resolve. §8 of the operating guide and `docs/openapi.json` both said
  Windows quotas were uncovered; both now state what each platform reports.
- **A server no longer dies because whatever was reading its stdout went away first.**
  `println!` panics on a failed write — the right answer for a command whose output *is*
  the job, and the wrong one for a process that serves afterwards. A banner written into a
  pipe with no reader left is a failed write, so the process exited mid-banner with
  `failed printing to stdout: The pipe is being closed. (os error 232)`, taking the server
  with it. A log shipper restarting, a wrapper's `| head` exiting, a supervisor rotating a
  pipe — the operating guide's own service recipes put a long-lived consumer there, and
  none of this is defensible from outside the process. The banner and the notes a running
  process writes now go through a locked handle and drop a line that cannot be written.
  The startup refusals are unchanged: they write and exit on the next line, so there is
  nothing left running for a panic there to take down.
- **A key the server generates for itself no longer goes to the log.** `serve_on`
  generates an API key when authentication is on and no key was registered, and wrote it
  with `tracing::info!` — a plaintext secret landing in whatever an embedding consumer's
  logs go to, at the level normal operation already runs at. The binary's key stopped
  going there when key issuing moved up to the configuration layer, and appears on the
  startup banner instead; this branch is the one a library consumer reaches, and it kept
  the old line. The key is now sent to `ServerConfig::generated_key`, and where that
  channel is unset the server says it is holding a key nothing can read — the key is
  neither logged nor silently kept, because a generated key nobody has authenticates
  nobody.

### Changed

- **Breaking (library):** `RateLimiter::check` returns `RateLimitDecision` instead of
  `Result<u32, Duration>`. The three variants are `Unlimited`,
  `Allowed { remaining, charge }` and `Limited { retry_after }`; the old signature had no
  way to say "no limit applies" except by reporting a full bucket, which is the defect
  above. Callers matching on `Ok`/`Err` need the two allowed cases separated.
- **Breaking (library):** `relay::registry::DeviceSummary` gained four fields, and
  `RateLimiter::refund` is new — it takes the `RateLimitCharge` from an `Allowed`
  decision, which the rate-limit middleware puts in the request's extensions. Naming the
  slot is what keeps a refund from returning a different caller's; an opaque "give one
  back" cannot tell the difference once the charge it meant has aged out of the window.
- **Breaking (library):** `api::ServerConfig` gained a `generated_key` field — breaking
  for code that constructs it as a struct literal, and `None` (what the builders set)
  restores the previous behaviour minus the log line. `ServerConfig::report_generated_key_to`
  sets it. This is the arrangement `relay::client::RelayClientConfig`'s `enrolled` already
  uses: the library reports the fact and the caller decides where it goes, rather than the
  library choosing a stream on its behalf.

## 0.18.0 — 2026-08-04

> ⚠ **A minor bump rather than a patch, because of one breaking library change**
> (`UploadError::Conflict`, below). HTTP callers need no change.

### Fixed

- **A device reached through a relay no longer advertises an upload chunk size that
  cannot get through.** The relay buffers a request body whole and forwards it as one
  frame, and gives the device a *fixed* 120s for the round trip — so the time a chunk
  needs grows with its size while the budget does not. The advertised default was
  chosen against the relay's body-size ceiling and never against that deadline, which
  left it silently requiring roughly 35 KB/s on the relay↔device leg. Below that a
  transfer did not run slowly, it failed at **zero bytes**, every time, with a `504`
  the caller could not tell apart from a broken link. A relay-joined device now
  advertises 256 KiB, derived from the deadline and a declared floor throughput rather
  than picked, with the relationship held by compile-time assertions.
- **`409 destination-busy` now names the session holding the destination.** A transfer
  lost to a timeout leaves a live session on the path, and every retry bounced off a
  refusal that identified nothing — the destination could be neither resumed nor
  cancelled, because every session route is keyed by an id the refusal declined to
  give. The body now carries `upload_id`.
- **A refused upload session is recorded in the audit trail.** The `upload.*` kinds all
  described sessions that had already opened, so a refusal left silence. This mattered
  most for the concurrent-session cap, which is a capability boundary — it stops a token
  holding only `fs.write` from exhausting process file descriptors and degrading routes
  that token has no capability over — and which fired with no trace at all.
- The startup banner names the effective upload chunk size whenever it is not the
  default, so a deployment that hands out a different number says so.

### Changed

- **Breaking (library):** `UploadError::Conflict` is now `Conflict { upload_id: String }`
  rather than a unit variant. Code matching it needs the field added. HTTP callers are
  unaffected except that the `409` body gained a key.
- Upload session ids are no longer a dense sequence — a refused create consumes one.
  They were never documented as contiguous, and nothing in this crate depends on it.

### Added

- `fs::RELAY_CHUNK_SIZE`, the chunk size advertised over a relay.
- `upload.refused` audit event, carrying `file`, `status`, and `reason`.
- `.cargo/config.toml` with `test-all` and `clippy-all` aliases. With `default = []`,
  a plain `cargo test --all` builds 9 test binaries instead of 16 and reports `ok` —
  the feature-gated suites compile to zero tests rather than failing. The existing
  CI feature-gate check now holds these aliases to the same rule it holds CI to.

### Documentation

- `USAGE.md` §3.2: **a timeout means the outcome is unknown, not that it failed.** A
  chunk that answered `504` may well have been written. The protocol already tolerated
  this — resending the chunk unchanged answers `409 offset-mismatch` with the true
  offset, no extra round trip — but nothing said so, and a consumer discarded 12 MB of
  a completed transfer as a result. No code changed for this; the contract existed and
  the documentation did not.
- `upload_id` format is documented (`^up-[0-9a-f]{16}$`) in `openapi.json`. It is
  lowercase hex, which every worked example had hidden by using session zero.
- `USAGE.md` §8 gains rows for `409 destination-busy` and a corrected `504`.

## 0.17.0 — 2026-08-03

### Fixed

- **The relay banner no longer announces certificate names the certificate does
  not have.** `--tls-self-signed` generates a certificate on first run and
  reuses it afterwards, so the names it carries are fixed at generation. The
  banner reported the names it had *requested* rather than the ones on disk: a
  relay restarted with a `--public-base` its certificate predates printed
  `Certificate covers: relay.example.com` for a certificate that did not name
  it, then offered `--relay-ca` as an alternative that could not verify that
  name. Devices joining with `--relay-fingerprint` were unaffected — that path
  pins the certificate and never checks the name — which is why this stayed
  hidden. The banner now asks the certificate on disk, lists only what it
  genuinely covers, names anything asked for and absent, and says how to
  reissue. Found by running a relay, not by reading it.

### Added

- `TlsFiles::covered_names`, reporting which of a set of names the certificate
  on disk is valid for. No new dependency — the check is `rustls`'s own name
  verification.

### Documentation

- The relay TLS section said `--public-base` gives the certificate that name.
  It does so only when the certificate is generated; a reused one is unchanged.
  Both cases are stated now, in place of the one sentence that covered neither.
- The troubleshooting row for a name mismatch quoted an error string the client
  no longer emits, so searching for what the screen said did not find it. (The
  neighbouring `BadSignature` row was re-checked against a running client and
  is unchanged.)
- `--help` presented `--relay-ca` as how devices trust a self-signed relay. The
  fingerprint printed in the banner is that path, and the caveat about which
  names a generated certificate carries belongs beside the flag that generates
  it.

## 0.16.0 — 2026-08-03

Everything below is startup output — what the program says about itself in the
first second, which is the one surface no test was watching and every operator
reads. Each item was found by running the binary, not by reading it.

### Fixed

- **Logs no longer carry ANSI escapes.** Colour was switched on whenever the
  logging crate was compiled with its `ansi` feature, and that default asks
  nothing about what is downstream: it does not test whether stderr is a
  terminal, and on Windows it does not enable the console's virtual-terminal
  mode. So escapes went wherever the logs went — into the file a service unit
  redirects to, into a pipe, and onto consoles that print them literally as
  `←[2m` in front of every line. Colour is now off unconditionally rather than
  guessed at: answering "can this terminal render an escape?" honestly on
  Windows needs the Win32 console API, which is a platform dependency and a
  block of `unsafe` bought for decoration on a headless gateway. The banner an
  operator actually reads was never coloured.

- **A generated API key now says it is not saved.** The key exists only in
  memory, so a restart issues a different one and every caller configured with
  the old value is refused — exactly the failure the relay's generated
  enrolment token already warned about, on a credential that said nothing.
  Behind a relay it is the quieter of the two: `--device-name` keeps the public
  URL stable across restarts by design, so the address you handed out goes on
  answering, with `401` to everyone. The banner now names `--api-key` and
  `SHELL_TUNNEL_API_KEY` as the way to pin it.

- **A relay's join line is the command, not a template.** It carried a literal
  `--enroll-token <token>` while the URL and certificate fingerprint on the
  same line were filled in, so the one line printed to be copied was the one
  line that could not be. A token the relay generated is already on screen
  three lines above, so the placeholder protected nothing. It is now
  interpolated when the relay generated it; a token you supplied stays a
  placeholder, since you have it already.

- **The audit trail's path is announced once.** An exposed server named it both
  in the posture banner and in a log line, two lines apart. The log line
  remains where it is the only announcement — a local server has no posture
  banner and can still be given `--audit-log`.

### Added

- **A device attached to a relay now prints the same `Try:` command a tunnel
  does.** The relay path announced a public URL and stopped there, so the one
  path that reaches a machine behind NAT was the one that never showed what to
  do with the result. A reconnect does not reprint the block — the URL has not
  changed — and is logged instead, on the stream that reported the drop.

### Changed

- **`relay::client::RelayClientConfig` gains an `enrolled` field** (breaking for
  code that constructs it as a struct literal; `None` restores the previous
  behaviour minus the stdout write). The client used to `println!` the device's
  public URL from inside the library: an embedding consumer got a write to
  stdout it never asked for, and one line of the binary's banner lived where no
  banner test looks — which is why the `Try:` block above could not be added
  until now. The client reports enrolment; the caller decides the wording, and
  whether a reconnect deserves any.

## 0.15.1 — 2026-08-03

### Fixed

- **A `denied` audit entry now names the path that was refused.** A request to a
  path the router does not match carries no route template, and the entry
  recorded the method alone — `{"route": "GET "}`. Scanning the API surface
  unauthenticated therefore left a run of byte-identical lines, and the trail
  that exists to answer "what was probed?" could not. An unmatched path is now
  recorded as the caller sent it; a matched route is still recorded as its
  template (`/api/v1/sessions/{id}`), so entries keep grouping instead of
  splitting one bucket per id.

  Because the raw path is caller-controlled, it is truncated past 256 bytes with
  ` (truncated)` appended. The marker starts with a space, which a request path
  cannot contain, so it cannot be forged.

- **A quote in `command` now reaches the shell as a quote (Windows).** The
  command line was passed with an API that applies the C runtime's
  argument-encoding rules, and `cmd.exe` does not parse its command line that
  way — so `"` arrived as a literal `\"`. Every command that needed quoting
  failed: `dir /b "C:\Program Files"` was a syntax error, `powershell -c "a | b"`
  ran only `a`, and a path containing a space had no working form at all. A
  caller who applied ordinary shell quoting was worse off than one who did not,
  which is the opposite of what an API taking a command line should do.

  Nothing new is granted by this. `/execute` hands its string to a shell by
  definition, so a token holding `exec` could already run anything the account
  can; what changed is that quoting means what it says. Unquoted commands are
  byte-identical, shell operators (`&`, `|`, `&&`) behave as before, and Unix
  was never affected.

- **A startup that could not take its port no longer announces success first.**
  The relay logged and printed `listening on <addr>` — plus a ready-to-paste
  join command — *before* attempting the bind. Against a port already in use,
  those lines were false by the time the failure appeared, and the operator was
  left with a join command for a relay that does not exist; pasting it into a
  device produced a dial timeout with nothing pointing back at the cause. The
  same shape existed on the tunnelled path, where the server was spawned as a
  task and the banner published a public URL, a generated API key, and a `curl`
  example without ever learning whether the port was taken.

  Both now bind first. The gateway already had this split (`api::bind`); the
  relay gained the matching `bind_relay` / `serve_relay_on` pair, and
  `serve_relay` is unchanged for callers with nothing to print in between.

- **A port already in use is reported in words.** Both the gateway and the relay
  ended a failed startup with the `Debug` form of an `io::Error` — `Error:
  Io(Os { code: 10048, kind: AddrInUse, ... })` — the one place in this binary a
  Rust internal reached an operator. The message now names the address, keeps
  the OS text, and gives the platform's command for finding what holds the port.

- **A device that cannot reach its relay now says what happened.** The only
  advice this path carried was for two certificate problems; every network
  failure fell through to a raw OS error, repeated forever with backoff. It did
  not even name the host and port being dialled — the relay URL appears in the
  startup banner and nowhere else.

  A timed-out dial and a refused one now read differently, because they mean
  different things: refused says the relay is not serving there, timed out says
  something between the two machines is dropping the connection. The timeout
  advice states outright that no flag of this program changes it — an operator
  looking at a failure suspects their own arguments first, because those are the
  only variable on screen, and in the incident behind this the host could not
  open *any* outbound connection. If a proxy environment variable is set, that is
  reported too, along with the fact that this client dials directly and does not
  use it.

  Classification comes from `io::ErrorKind`, never from the message text: an OS
  error is written in the machine's own language, and the incident's console was
  in Korean. A unit test pins that, so a regression to string matching fails.

- **A gateway refused a TLS flag by naming flags the caller had not passed.**
  `--tls-self-signed` fills in `--tls-cert`/`--tls-key` while arguments are
  parsed, and the refusal reported those instead — sending the operator looking
  for two flags they never wrote. It now names what was given.

### Documentation

- **A session was described as running a different shell than `/execute`. It
  does not.** Both run `cmd /c` on Windows and `sh -c` on Unix, and a session
  runs each command in a fresh one — `set FOO=bar` is not visible to the next
  call and a `cd` does not persist. The `shell` field on `POST /sessions` is
  accepted and has no effect. USAGE §3 and §3.2 and the OpenAPI schema now say
  all three, and a test pins them so the sentence cannot go stale unnoticed.
  What a session actually offers — an id the audit trail records against,
  per-session `working_dir` and `env`, a place for streaming to attach — is
  stated in its place.

- **`--help` said a gateway serves HTTPS with no reverse proxy needed. Both
  halves were false.** A gateway refuses the TLS flags at startup, and its own
  refusal says to put a reverse proxy in front. The section is now scoped
  ``TLS OPTIONS (with `relay`)`` — matching the scope the relay's other section
  already carried — and states that a gateway's socket is plaintext. The two
  dial-trust flags that were filed under it, `--relay-fingerprint` and
  `--relay-ca`, moved next to `--relay`, which is what they belong to.
  `USAGE.md` §6 listed the same two TLS rows in the gateway table, directly
  above a line introducing the relay's flags as what it "additionally accepts";
  they have moved to the relay table. The prose section on TLS was already
  correct — only the reference tables were wrong.

- **`--help` filed five mode-independent flags under the relay's section.**
  `--check-update`, `--update`, `--no-update-check`, `-h` and `-V` trailed the
  end of ``RELAY OPTIONS (with `relay`)``, having simply been left where the
  list ran out. None of them concerns the relay — one flat parser reads every
  flag, and the update trio exits before a server of either kind starts — and
  the help contradicted itself further down, where the examples show
  `shell-tunnel --check-update` with no subcommand. They now sit under their own
  unscoped `OTHER OPTIONS`. Scoping the TLS header above (previous entry) is
  what sharpened this: once every named section carries a mode, whatever trails
  the last one inherits a scope nobody wrote.

- `USAGE.md` §4 named one gap in the audit trail — requests refused for carrying
  an unrecognised field. Four more refusals reach the same place and were left
  unnamed: a malformed JSON body, a query string that fails to parse, a path
  parameter that fails to parse, and a body over the size limit. The section now
  lists them, and separately states that successful reads (`list`, `stat`,
  `download`) are not recorded at all — previously discoverable only by noticing
  no such kind in the event table.

- **A server that generates its own API key now prints it on stdout, at every
  log level.** `--require-auth` (and `--preset`/`--capabilities`, which also
  switch authentication on) generate a key when none was supplied. On a
  loopback bind that key was created inside the server and reported only as an
  `INFO` log line, so `-l warn` or quieter started a server that enforced
  authentication and told nobody the key — no copy of it existed anywhere, and
  the only symptom was every request answering `401`. The key is now issued
  before the banner and printed there, which is not something a log level can
  silence.

  A reachable server (tunnel, relay, or non-loopback bind) already printed its
  key on the banner and is unchanged.

  Because the key now exists before the server starts, it is no longer written
  to the application log at all. That closes a smaller gap in the same place:
  the audit trail deliberately records no tokens, while the log was carrying
  one in plaintext.

## 0.15.0 — 2026-08-01

### Fixed

- **A request field this server does not recognise is now refused instead of
  dropped.** Every request type accepted unknown fields silently, which is
  serde's default. That is ordinarily harmless, but not here: the optional
  fields on this API either ask for something *safer* or say *where* to act, so
  dropping one leaves the less safe default in place — and the response still
  reports success.

  What that cost, all confirmed against a running server:

  - `DELETE .../fs/file?dryRun=true` **deleted the file it was asked to
    preview**, and answered `204`. The correct spelling, `dry_run=true`,
    answers `200` with the preview and removes nothing. The two differ by one
    letter's case and both are success statuses.
  - `timeoutSecs` ran the command with no timeout at all — five seconds against
    a requested one — and reported `timed_out: false`, which reads as having
    finished within the limit.
  - `workingDir` ran the command in the server's default directory rather than
    the requested one, and reported `success: true`.
  - `{"command": "cmd", "args": [...]}` — the shape `spawn`-style APIs use —
    started a bare shell that exited at EOF and reported `success: true,
    exit_code: 0`, byte-identical to sending no arguments at all. The command
    the caller asked for never ran. (`command` is the whole command line here;
    there is no `args` array.)

  Not every field failed this way, and the exception is the useful one:
  `recursive` already refused a typo, because omitting it is a `400`. It is an
  opt-in to the *destructive* behaviour, so a slip fails safe. `dry_run` is the
  opposite shape, and that is what made the same slip destructive.

  Refusals name the offending field and list the accepted ones, so a caller can
  correct the request from the response alone.

### Changed

- **Breaking: a request carrying an unknown field now fails.** Callers sending
  extra fields will see a refusal where they previously saw success. Those
  fields were already being ignored, so the refusal exposes an existing
  misbehaviour rather than introducing one — a client that relied on a field
  being honoured was not getting that, and a client that sent one harmlessly
  need only stop sending it.

  The refusal is **`422`** for a JSON body and **`400`** for a query string,
  both as `text/plain` rather than the JSON error envelope. The two codes come
  from different layers of request parsing and are documented rather than
  normalised; normalising them would mean a custom extractor on every route
  whose only job is to relabel a status. A request the authentication layer
  turns away first still answers `401`, unchanged.

  Neither refusal reaches the audit trail — both happen before any handler
  runs. `USAGE.md` §4 names the gap alongside the one it already had.

- **Breaking: `WsMessage` is split into `WsClientMessage` and
  `WsServerMessage`.** The two directions want opposite strictness and one
  shared type could only have one. Client input is strict, for the reason
  above. Server output is deliberately *not*, so a consumer built against this
  version keeps parsing a later server that adds a field — locking that down
  would trade one silent failure for another. A client that sent a
  server-shaped message (`output`, `result`, `error`) now gets a parse error
  where it was previously ignored.

### Documentation

- `openapi.json` declares `additionalProperties: false` on request schemas, and
  §8 gains the unknown-field refusal. The `/execute` description now states
  that `command` is a whole command line with no `args` array — the mismatch
  with `spawn`-style APIs is what produced the silent no-op above.

## 0.14.1 — 2026-08-01

### Fixed

- **A relayed request refused for its size now reports the refusal, not a
  connection failure.** A request body over a route's own limit but under the
  relay's 8 MiB ceiling is forwarded to the device, whose server answers `413`
  before the body has finished arriving and then closes. Writing on into a
  closed peer draws a RST, and a RST discards whatever is still unread in the
  receive buffer — so the device's relay client, which wrote the body to
  completion and only then read, lost the answer already sent and reported
  `502 device could not reach its local server` in its place.

  The two point in opposite directions: `413` means split the request, `502`
  sends someone to check whether the device is still alive. It reproduced as a
  race rather than a constant — on loopback the write usually wins, so roughly
  one attempt in ten lost the `413`, while across a relay the first attempt
  lost it.

  The client now reads concurrently with the write and stops writing as soon as
  an answer starts arriving. Neither half suffices alone: reading in parallel
  gets the bytes somewhere a later RST cannot reach, and stopping the write is
  what keeps the RST from being provoked at all.

### Documentation

- **The server's own 2 MiB request body limit is documented.** `USAGE.md`
  counted two ceilings — the relay's 8 MiB request and 16 MiB response — and
  never mentioned the limit that applies to every route setting none of its
  own. It is the lowest of the three and therefore the first one an oversized
  request meets, with or without a relay. §10 gains it, the §8 `413` row names
  all three causes, and `openapi.json` declares `413` on the four routes that
  take a body and do not raise it (`POST /api/v1/execute`, `POST
  /api/v1/sessions`, `POST /api/v1/sessions/{sessionId}/execute`, `POST
  /api/v1/fs/uploads`) — as `text/plain`, since that refusal comes from the
  request layer rather than a handler and so does not carry the JSON error
  envelope.

## 0.14.0 — 2026-08-01

### Added

- **Two audit kinds for a delete that removed nothing.** `fs.delete.refused`
  records a removal the server turned away before touching the disk, with
  `reason` carrying the same code the HTTP body does — `recursive-required`,
  `staging-in-tree`, or `reserved-path`. `fs.delete.failed` records one that
  was attempted and the filesystem turned down, with the underlying error as
  its `reason`. Both carry `status`, the shape the authentication layer's
  `denied` events already use.

  Every other refusal in the file API already left a trail: the authentication
  layer writes `denied`, and an upload that does not complete writes
  `upload.rejected` or `upload.failed`. Delete recorded only its successes, so
  "why did that cleanup not go through" had no answer after the fact — and the
  refusal worth asking that about, a tree held back by an upload in flight, was
  the one leaving no evidence beyond the `409` the caller saw.

  Not split per reason, unlike the four kinds on the success side: those differ
  in how exact their counts are, which is what an operator greps for. Neither
  of these carries counts, so `reason` distinguishes them and the grep surface
  stays where it is.

- **`/execute` output is capped, and says when it was cut.** The response now
  carries `total_bytes` (what the command produced) and `truncated` (whether
  `output` is only a prefix), and `output` stops at `max_output_bytes` — 1 MiB
  unless the request names a smaller figure, or a larger one up to an 8 MiB
  ceiling. `truncated` is always present, including when false, so a complete
  answer is never inferred from a missing field.

  Nothing bounded this before: the only effective limit was the timeout, which
  bounds time rather than size, so a single `cat` of a large file was held whole
  in memory and then serialised into one JSON response — and behind a relay that
  response could not be delivered at all. The filesystem API already worked the
  other way, reporting `truncated` on a listing for exactly this reason;
  `/execute` was the one route outside that rule.

  The cap cannot be disabled, only moved within its ceiling: an uncapped
  response is the failure this exists to prevent. To read more than it allows,
  redirect the output to a file and fetch it with `GET /api/v1/fs/file`, which
  supports `Range`. Streaming is unaffected — a WebSocket consumer receives
  every chunk as it arrives, and its `result` message now carries `total_bytes`
  so it can confirm the whole stream arrived.

- **An `execute` audit entry says when output was capped.** A capped execution
  now records `output_bytes` — what the command produced, not what the response
  returned. The field appears *only* when output was discarded, so its presence
  is the signal and an entry without it describes a response that carried
  everything.

  The response is not kept anywhere, so once a caller holds a short `output`
  the trail was the only place left to learn whether the command had said more
  — and it did not say. A truncated result was indistinguishable after the fact
  from a command that simply printed little. Streaming executions never carry
  it: a WebSocket consumer receives every chunk regardless of the cap, so there
  is nothing about that delivery to flag.

### Fixed

- **`--help` says that `--api-key` adds to a config file's keys.** It described
  what the flag is for but not how it combines, while `--capabilities` and
  `--preset` — right below it, and *replacing* a file's scope since this
  release — read the same way at a glance. An operator passing `-k` to rotate a
  key would leave the file's key valid and have no indication of it. The
  operating guide already said so; the two surfaces drift independently, which
  is why this one went unnoticed.

- **A device no longer treats a failed body read as an empty body.** Reading
  the forwarded request body matched only the success case and fell through to
  an empty `Vec` for everything else, so a read error would have replayed the
  request locally without what it was carrying — a chunk `PATCH` appending
  nothing and answering as though it had. The relay's own receive loop had the
  mirror image of this on the response side. The relay caps a request body
  before forwarding, which is what kept this unreachable; correctness resting
  on an upstream limit is not a contract.

- **A response too large for the relay no longer arrives as an empty `200`.**
  A device returns a response body as a single frame, so a body over the
  WebSocket message limit — 16 MiB — fails the relay's read of it. That failure was
  indistinguishable from a clean close: the receive loop stopped, and the
  status — already taken from the header frame that arrives before the body —
  went out as the device's own. A caller downloading a 20 MiB file got
  `200 OK`, `content-type: application/json`, `content-length: 0`, and no
  indication the file had not been delivered. The same threshold truncated
  large `execute` output.

  The relay now answers `502`, which is what a failed read of an upstream
  response means. Use `Range` to fetch a file larger than one response can
  carry; the ceiling is on a single response, not on the file. Documented
  under Limits alongside the request-body ceiling, which is a separate and
  smaller number — the two were easy to conflate while only one of them was
  written down.

- **A recursive-delete preview is no longer refused by an upload in flight.**
  `dry_run=true` was turned away with the same `409 staging-in-tree` as the
  removal, which left a caller holding a refusal and no way to learn how large
  the tree was or what was holding it — the question a preview exists to answer.
  A preview touches nothing, so there is no upload to protect it from. It now
  answers `200` with a new `staging_in_tree` field, present on every tree
  answer including when `false`, so a successful preview cannot be mistaken for
  permission to proceed. The removal itself is still refused.

- **A generated relay enrolment token says that it is not saved.** Starting
  `shell-tunnel relay` without `--enroll-token` generates one and keeps it
  nowhere, so a restart invalidates every attached device's join line at once —
  and the devices do not report it, they retry in backoff against a token the
  relay no longer knows. The self-signed certificate beside it *is* written to
  disk and reused, which gave an operator every reason to assume the token was
  too. The banner now says otherwise at the one moment they are looking at it.

- **`--allow-host` no longer fails silently on a published server.** Host
  checking is off wherever the server is deliberately reachable under a name it
  may not know — a tunnel assigns one, a relay routes by path — and the flag was
  not merely ignored there but never read, with no warning and no refusal. An
  operator who passed it believed the server answered to one name while it
  answered to every name. The startup banner now says the flag was not applied.

  Turning the check off is unchanged and is not the defect: host checking
  answers DNS rebinding, which does not apply once the server is published, and
  enforcing it would refuse legitimate traffic. It is also not access control —
  a caller holding the token reaches the server under whatever name the tunnel
  or relay publishes. Narrow what a token can do instead.

- **An upload no longer leaves its staging directory behind.**
  `.shell-tunnel-uploads` was created for a transfer and never removed: `.part`
  files were swept but the directory holding them stayed, and since `list`
  hides it and `stat` and `delete` refuse it by name, the file API could not
  clear an artifact the file API had made. Reaching the whole machine that was
  one per directory anyone had ever uploaded to, and a token holding
  `fs.read`/`fs.write` without `exec` — the case `--fs-root` exists for — had
  no way to remove it at all.

  It is now reclaimed when the last transfer staging through it ends, whether
  that transfer completed, was abandoned, or was swept as idle. A directory
  another session is still staging through is left alone, and the reservation
  guard on `stat` and `delete` is unchanged: whoever made the directory clears
  it, rather than the guard being relaxed to let callers do it.

- **`--audit-log` no longer claims to record every refusal.** It records
  executions, requests the authentication layer denies, and the file operations
  the event-kind table lists. The promise was wider than the trail — the two
  delete refusals it missed are recorded as of the `Added` section above, but a
  request whose *path* does not resolve still writes nothing on any file route,
  and the documentation now says so instead of implying otherwise.

### Changed

- **The defaults now follow reachability.** A tunnel, a relay, or a non-loopback
  bind puts the server in a reachable posture: authentication is required, the
  issued token is scoped rather than wildcard, and an audit trail is written. A
  loopback bind with no public path is unchanged — no file is created and
  nothing is narrowed. There is no flag to select this; the reachability you
  asked for decides it.

- **A non-loopback bind counts as reachable on its own.** Previously only a
  tunnel or a relay did, and `-H 0.0.0.0` merely produced a warning when
  combined with one. A LAN is other people's machines.

- **The startup banner names the one combination that is a hazard.** A token
  holding `fs.read`/`fs.write` without `exec` — what `--preset file-read` and
  `--preset file-write` grant — has no route to a file except the file API, so
  `--fs-root` is the only thing that confines it. Run without one, the banner
  now says so on its own line instead of leaving the operator to draw the
  conclusion from three separately true lines. The test is the resolved
  capability set, not the preset name, so `--capabilities fs.read` reaches it
  too; a token holding `exec` never does, since there the file API grants
  nothing `exec` did not already reach. It also requires authentication to be
  on: with `--no-auth` no token is ever demanded and every route is open, so
  there is no scope in force to describe.

### Breaking

- **`/execute` no longer returns unlimited output.** `output` stops at
  `max_output_bytes` (1 MiB by default, 8 MiB ceiling). A caller that relied on
  one response carrying a command's entire output must either lower what the
  command produces, raise the cap within its ceiling, or write the output to a
  file and fetch it with `GET /api/v1/fs/file`. `truncated` and `total_bytes`
  on every response say which case applies. Described under Added above.

- **A configured bind address and port now take effect.** `server.host`,
  `server.port`, `SHELL_TUNNEL_HOST`, and `SHELL_TUNNEL_PORT` were read and
  then overwritten: both fields were assigned from `-H` and `-p` on every
  start, and those flags carry their own defaults, so a configured value never
  survived even when no flag was passed. They now apply unless a flag names
  one.

  **This can change how an existing configuration starts.** A file saying
  `"host": "0.0.0.0"` previously produced a quiet loopback server; it now binds
  `0.0.0.0`, which is a reachable posture — so that server requires
  authentication, scopes its issued token, and writes an audit trail. If a
  loopback bind is what you want, remove the setting or pass `-H 127.0.0.1`.

- **Naming a scope on the command line replaces the file's scope.**
  `--capabilities` did not clear a `preset` the file named; the two were
  unioned, so a file saying `"preset": "operator"` plus a command line saying
  `--capabilities fs.read` issued a token holding operator's whole set *and*
  `fs.read` — `exec` still among them, though the command line was narrowing.
  Either flag now clears both of the file's scope settings before applying what
  was named. Within one command line the union stays: `--preset operator
  --capabilities fs.read` is still a request to add.

  A configuration that relied on adding a capability to a file's preset from
  the command line must now name the whole set it wants, on one side or the
  other. `--api-key` is unchanged and still adds.

- **`--preset read-only` is removed.** It granted only `session.read`, so it
  could not read a file despite its name. `file-read` (`fs.read`) and
  `file-write` (`fs.read`, `fs.write`) replace it with sets that name what they
  grant; `--capabilities session.read` reproduces the old set exactly. An
  unknown preset already refused startup, so this cannot pass silently.

- **A token issued on a reachable server carries `operator`, not the wildcard.**
  Its reach today is the same — `operator` holds `exec`, which reaches every
  file the process can. What changes is that it no longer inherits capabilities
  added in later versions. Pass `--preset full-control` to keep the wildcard.

- **`--no-auth` is refused with a non-loopback bind**, as it already was with a
  tunnel or a relay.

- **A reachable server writes `shell-tunnel-audit.jsonl`** in the working
  directory unless `--audit-log` names another path. This is the second
  exception to "no file is created that nobody asked for" — the first is the
  self-signed certificate, and the shape is the same.

## 0.13.0 — 2026-07-31

### Added

- **Recursive delete, opt-in.** `DELETE /api/v1/fs/file?path=<dir>&recursive=true` removes
  a directory and everything under it. Without the flag a directory is refused with `400
  recursive-required`, so a call meaning to remove one file cannot take a tree with it by
  mistake. A file, symlink, or other non-directory node still needs no flags at all —
  `204`, no body, exactly as before this release.
- **`dry_run=true`** reports what a removal would take — `removed`, `bytes`, and up to
  `limit` `entries` (`truncated` marks a longer list) — through the same walk the removal
  itself uses, without touching the disk.
- A tree holding an upload in flight is refused whole (`409 staging-in-tree`) rather than
  partly removed. A removal that only partly succeeds answers `500 partial-delete` with
  the counts and a `failures` list; a `dry_run` that could not enumerate everything
  answers `500 preview-incomplete` instead, since nothing was removed there and the counts
  are a lower bound rather than exact.
- The audit trail records a directory removal as `fs.delete`, `fs.delete.dry_run`,
  `fs.delete.preview_incomplete`, or `fs.delete.partial`, matching the convention the
  upload events already use — the split is what makes a partial failure greppable on its
  own rather than folded into a generic success kind. `fs.delete.preview_incomplete` is a
  `dry_run` that hit an enumeration failure: the disk is untouched, same as
  `fs.delete.dry_run`, but the entry count is only a lower bound rather than exact.

  These guard against a caller's mistake, not against a caller. A token holding
  `fs.write` can already remove anything the server can reach.

## 0.12.3 — 2026-07-31

### Fixed

- **Relay: a request carrying `Expect: 100-continue` came back `500` even though the
  device handled it.** The relay replayed the header onto the device's own local HTTP
  call; that server answered with an interim `100 Continue`, the device reported the
  interim response as the response, and the relay tried to return `100` as a final
  status — which cannot be written as one, so an empty `500` was substituted.

  The request always succeeded. Only the status the caller saw was wrong, which is the
  worst way for this to fail: a non-idempotent `execute` reported as failed *after it
  had already run*, and an upload chunk written but reported lost. `curl` adds the
  header automatically for bodies over roughly a kilobyte, so this affected every
  sizeable upload while small `execute` payloads did not. Present since 0.10.0.

  If you saw `500` from a relay and retried, check whether the first attempt had
  already taken effect.

### Changed

- CI now runs tests and clippy with `relay-client` enabled, and lints test targets.
  Both relay end-to-end files are gated behind that feature, so the previous
  configuration compiled them to zero tests and reported green without running them —
  which is how the defect above survived three minor versions.

## 0.12.2 — 2026-07-31

### Fixed

- **The upload staging directory was reachable through the file API when no `--fs-root`
  was set.** The guard matched `.shell-tunnel-uploads` as a path prefix, which is where
  it sits inside a jail; without one, staging follows the destination and the name lands
  mid-path, so the test stopped matching. `stat` and `list` reported the directory,
  `download` served in-flight `.part` contents belonging to another upload, and `delete`
  removed another session's staging file. Affects 0.12.0 and 0.12.1. Matched per path
  segment now, at any depth.

  A directory of your own named `.shell-tunnel-uploads` is refused as well. The name is
  reserved.

## 0.12.1 — 2026-07-31

### Fixed

- **Data loss: a second upload into the same directory destroyed the first.** Without
  `--fs-root`, staging follows the destination, so uploads heading for one directory
  share a staging directory — and opening a session swept that directory
  unconditionally, removing an in-flight session's staging file. The session kept its
  open handle, so nothing looked wrong until the end: every chunk answered 200 with an
  advancing offset and the session reported the full size received, then `complete`
  failed with a "file not found" error after the whole file had been uploaded. Affects
  0.12.0 only. The sweep now leaves any staging file younger than the session TTL, and
  leaves any whose age cannot be read.

  If you ran 0.12.0 with concurrent uploads into one directory, transfers that reported
  every chunk accepted but failed at `complete` were lost and need re-sending.

## 0.12.0 — 2026-07-31

### Changed

- **The file API no longer needs `--fs-root`, and no longer confines itself to one
  directory by default.** It now reaches whatever the account running the server
  reaches — the same places a command it runs would. `path` is an absolute path when
  no root is set (`C:/data/x.bin`, `/srv/deploy/x.bin`), and stays root-relative when
  one is. The startup banner names the effective scope on every run.

  The previous default confined the file API while `exec` — which every preset carrying
  file capabilities also carries — could already read and write anything the server
  could. That combination withheld no access; it only forced large transfers onto a
  slower route for any destination outside the chosen directory, which is the opposite
  of what these endpoints exist for. `--fs-root` still confines, for the case where
  confinement is a real boundary: a token granted `fs.read`/`fs.write` and **not**
  `exec`.

  On Windows the old shape could not express the common case at all: there is no path
  above `C:\` and `D:\`, so `--fs-root C:\` could never reach a second drive.

- **`operator` now carries `fs.read` and `fs.write`.** Same reasoning: the preset
  already grants `exec`. `read-only` still carries neither, and there the exclusion is
  a genuine boundary — that preset has no `exec` and so no other route to a file's
  contents.

- **`fs-not-enabled` (403) is no longer reachable from the binary.** There is no longer
  a configuration in which the file API is absent; a token either holds `fs.read`/
  `fs.write` or is refused for the capability it lacks. Deliberate: with `exec` present,
  a switch that turned off the file API would have suggested a protection it could not
  provide. Library callers building an `AppState` without a root still get it.

- `--audit-log` is only checked against `--fs-root` when that flag narrows the scope.
  Machine-wide there is nowhere outside to point the log at; the banner says so rather
  than implying a containment that is not there.

### Fixed

- `--help` aligned the two file-API flags with the rest of the option list.

## 0.11.0 — 2026-07-30

### Added

- **Filesystem API** — list, stat, download, upload, and delete inside a directory named
  by `--fs-root`. Off entirely unless that flag is given at startup.
- Downloads use HTTP `Range`, so resuming needs no client-side protocol beyond what any
  HTTP client already speaks; `If-Range` refuses to stitch a stale prefix onto a file
  that changed mid-transfer, falling back to the whole file instead of serving
  mismatched bytes.
- Uploads run as sessions: declare a size and a whole-file SHA-256, send chunks at
  per-chunk offsets, and the file is verified end to end and renamed into place
  atomically — a partial file never appears at the destination. `--fs-chunk-size` sets
  the advertised chunk size (default 4 MiB); refused at startup at or above the relay's
  8 MiB request-body ceiling, since a chunk that size could never cross a relay anyway.
- `list` is paginated by an opaque path cursor rather than an offset, so a file added or
  removed mid-walk cannot invalidate a page already handed out. An unpaginated listing
  would also exceed the relay's body ceiling on exactly the directory sizes this
  endpoint exists to serve.
- New capabilities `fs.read` and `fs.write`, deliberately absent from the `operator` and
  `read-only` presets: adding them there would hand file access to tokens already issued
  for a server that had none. Request them explicitly — `--capabilities fs.read,fs.write`.
  `full-control`'s wildcard already covers both, as it does every capability.
- Transfers are audited at session granularity — start, completion, checksum rejection,
  and cancellation all leave an entry — including sessions abandoned and later swept for
  being idle too long, so the trail never shows a session starting with no matching end.
- `--audit-log` may not resolve inside `--fs-root`; startup is refused rather than allowed,
  naming both paths. An `fs.write` token could otherwise delete or overwrite the trail
  recording its own actions. The check runs before the log file is opened, so a refused
  startup never leaves a stray file inside the root it declined to trust.
- New default dependency: `sha2`, for the upload integrity check.

## 0.10.0 — 2026-07-24

### Breaking

- **A port-less `--public-base` now inherits the relay's listen port.** Previously
  `--public-base https://relay.example.com` advertised port 443 (the URL scheme
  default) regardless of `-p`, so a relay on `-p 8443` printed URLs nobody was
  serving unless a proxy forwarded 443 here. Now the advertised URL — in the
  startup banner, the enrolment reply, and `/relay/v1/devices` — uses the listen
  port, so a direct-exposed relay works without naming the port twice.

  **Migration — reverse proxy on 443 → 8443:** the old behaviour relied on the
  port-less form meaning 443. Name the port devices actually dial:

  ```
  # before (0.9.x): advertised https://relay.example.com  (port 443)
  shell-tunnel relay -p 8443 --public-base https://relay.example.com
  # after (0.10.0): name the proxy's port explicitly
  shell-tunnel relay -p 8443 --public-base https://relay.example.com:443
  ```

  An explicit port is always honoured verbatim, so `:443` restores the previous
  advertised URL. Relays with no proxy (direct HTTPS on 8443) need no change and
  now advertise `:8443` automatically. The startup banner prints a note whenever a
  port was inherited.

### Changed

- Startup banner: the five-line "restart with `--public-base …:8443`" warning is
  replaced by a two-line note stating which port was inherited and pointing the
  proxy case at the explicit override.
- Docs/help: direct-exposure examples drop the now-redundant `:8443`; the proxy
  example names `:443` explicitly.
