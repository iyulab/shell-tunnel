//! Command-line interface for shell-tunnel.
//!
//! Uses lexopt for minimal binary size overhead (~34KB).

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;

/// Command-line arguments.
#[derive(Debug, Clone)]
pub struct Args {
    /// Host address to bind to.
    pub host: IpAddr,
    /// Whether the bind address was stated rather than defaulted.
    ///
    /// Without this the default is indistinguishable from a choice, and
    /// `apply_args` overwrites a configured `server.host` with `127.0.0.1` for
    /// a user who passed no flag at all. Since 0.14.0 that field also decides
    /// the security posture, so "not stated" has to be a fact the config layer
    /// can read rather than one it has to guess.
    pub host_explicit: bool,
    /// Port to listen on.
    pub port: u16,
    /// Whether the port was stated rather than defaulted.
    ///
    /// A relay-attached device serves only itself on loopback, so the port is an
    /// implementation detail there — but only if the user did not ask for one.
    /// Also what keeps `apply_args` from overwriting a configured
    /// `server.port`, the same way `host_explicit` does above.
    pub port_explicit: bool,
    /// Path to configuration file.
    pub config: Option<PathBuf>,
    /// API key for authentication (overrides config file).
    pub api_key: Option<String>,
    /// Disable authentication.
    pub no_auth: bool,
    /// Require authentication, auto-generating an API key if none is provided.
    pub require_auth: bool,
    /// Capability strings scoping the issued token(s) (empty = full-control).
    pub capabilities: Vec<String>,
    /// Role preset scoping the issued token(s) (operator/file-write/file-read/full-control).
    pub preset: Option<String>,
    /// Disable rate limiting.
    pub no_rate_limit: bool,
    /// Expose the server through a Cloudflare quick tunnel.
    pub tunnel: bool,
    /// Expose the server through an arbitrary tunnel command.
    pub tunnel_command: Option<String>,
    /// Run as a relay server (`shell-tunnel relay`) instead of a shell gateway.
    pub relay: bool,
    /// Attach to this relay instead of publishing through a tunnel.
    pub relay_url: Option<String>,
    /// Shared secret devices present to attach to this relay.
    ///
    /// Parsing fills it from `--enroll-token` only.
    /// [`Args::resolve_enroll_token`] reads `--enroll-token-file` and
    /// [`ENROLL_TOKEN_ENV`]; the binary calls it when it starts serving, not
    /// while parsing, because a Windows service moves to its executable's
    /// folder in between and a relative file path is meant from there.
    pub enroll_token: Option<String>,
    /// File holding the enrol token, read by [`Args::resolve_enroll_token`].
    ///
    /// The point of it is that a process's arguments are readable by every
    /// account on the machine and its files need not be: a service started
    /// with `--enroll-token` shows the secret to anyone who lists processes.
    pub enroll_token_file: Option<PathBuf>,
    /// Public base URL this relay is reachable at.
    pub public_base: Option<String>,
    /// Port of the relay's status page on loopback; none unless asked for.
    pub panel: Option<u16>,
    /// Proxies in front of the relay whose `X-Forwarded-For` it believes.
    pub trusted_proxies: Vec<std::net::IpAddr>,
    /// Stable name to claim on the relay (keeps one URL across reconnects).
    pub device_name: Option<String>,
    /// Update this device to the version its relay announces, once idle.
    ///
    /// Off by default: replacing the running binary with one fetched from the
    /// network is the kind of change this project makes only when asked.
    pub follow_relay_updates: bool,
    /// PEM certificate chain for serving HTTPS directly.
    pub tls_cert: Option<PathBuf>,
    /// PEM private key matching `tls_cert`.
    pub tls_key: Option<PathBuf>,
    /// Generate a self-signed certificate when none is present.
    pub tls_self_signed: bool,
    /// Expect exactly this certificate fingerprint from the relay.
    pub relay_fingerprint: Option<String>,
    /// Extra PEM certificate authority to trust when dialling a relay.
    pub relay_ca: Option<PathBuf>,
    /// Run as a local reverse-proxy that forwards to one relay-attached device
    /// (`shell-tunnel connect`), instead of a shell gateway or a relay server.
    pub connect: bool,
    /// The device to forward every request to, when `connect` is set.
    pub peer: Option<String>,
    /// Additional host names this server answers to.
    pub allow_hosts: Vec<String>,
    /// Append an audit trail of executions and refusals to this file.
    pub audit_log: Option<PathBuf>,
    /// Directory the filesystem API is confined to. `None` disables the API.
    pub fs_root: Option<PathBuf>,
    /// Named-action definitions to serve under `/api/v1/actions`.
    pub actions: Option<PathBuf>,
    /// Loopback HTTP services to expose at `/x/<name>/…`, as `<name>=<url>`.
    pub expose: Vec<String>,
    /// Chunk size advertised to upload clients, in bytes.
    pub fs_chunk_size: Option<usize>,
    /// The folder `/api/v1/checkpoints` saves. Needs the three flags after it;
    /// see [`Args::checkpoint_settings`].
    pub checkpoint_root: Option<PathBuf>,
    /// Where checkpoints are kept.
    pub checkpoint_store: Option<PathBuf>,
    /// How many checkpoints are kept.
    pub checkpoint_keep: Option<usize>,
    /// How many bytes of file content the store holds.
    pub checkpoint_max_bytes: Option<u64>,
    /// The largest file a checkpoint includes.
    pub checkpoint_max_file_bytes: Option<u64>,
    /// Rotation limit for the audit trail exactly as the operator wrote it.
    ///
    /// `None` means the flag was absent, which is *not* the same as unbounded —
    /// see [`Args::audit_rotation_limit`], which is what callers should use.
    /// Kept raw so the three cases (absent / a size / an explicit `0`) stay
    /// distinguishable here.
    pub audit_max_bytes_raw: Option<u64>,
    /// Kill whatever a command leaves running when the command ends.
    ///
    /// Off by default: a command that deliberately starts a daemon expects it
    /// to outlive the request, and turning that off by default would break it
    /// silently. See `src/process.rs`.
    pub kill_orphans: bool,
    /// Allow any CORS origin (permissive; opt-in for browser UIs). With
    /// authentication off it also turns off the refusal of other origins.
    pub cors_allow_any: bool,
    /// Log level (error, warn, info, debug, trace).
    pub log_level: Option<String>,
    /// Also write the log to this file.
    pub log_file: Option<PathBuf>,
    /// Rotation limit for the log file exactly as the operator wrote it; use
    /// [`Args::log_rotation_limit`].
    pub log_max_bytes_raw: Option<u64>,
    /// Show version and exit.
    pub version: bool,
    /// Show help and exit.
    pub help: bool,
    /// Check for updates and exit.
    pub check_update: bool,
    /// Perform self-update and exit.
    pub update: bool,
    /// Disable automatic update check on startup.
    pub no_update_check: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".parse().unwrap(),
            port: 3000,
            host_explicit: false,
            port_explicit: false,
            config: None,
            api_key: None,
            no_auth: false,
            require_auth: false,
            capabilities: Vec::new(),
            preset: None,
            no_rate_limit: false,
            tunnel: false,
            tunnel_command: None,
            relay: false,
            relay_url: None,
            enroll_token: None,
            enroll_token_file: None,
            public_base: None,
            panel: None,
            trusted_proxies: Vec::new(),
            device_name: None,
            follow_relay_updates: false,
            tls_cert: None,
            tls_key: None,
            tls_self_signed: false,
            relay_fingerprint: None,
            relay_ca: None,
            connect: false,
            peer: None,
            allow_hosts: Vec::new(),
            audit_log: None,
            actions: None,
            expose: Vec::new(),
            audit_max_bytes_raw: None,
            fs_root: None,
            fs_chunk_size: None,
            checkpoint_root: None,
            checkpoint_store: None,
            checkpoint_keep: None,
            checkpoint_max_bytes: None,
            checkpoint_max_file_bytes: None,
            kill_orphans: false,
            cors_allow_any: false,
            log_level: None,
            log_file: None,
            log_max_bytes_raw: None,
            version: false,
            help: false,
            check_update: false,
            update: false,
            no_update_check: false,
        }
    }
}

impl Args {
    /// The checkpoint settings the flags describe, or `None` when no
    /// checkpoint flag was given.
    ///
    /// Four flags go together: there is no default for where the checkpoints go
    /// or how much they may take.
    pub fn checkpoint_settings(&self) -> Result<Option<crate::checkpoint::Settings>, String> {
        let required = [
            ("--checkpoint-root", self.checkpoint_root.is_some()),
            ("--checkpoint-store", self.checkpoint_store.is_some()),
            ("--checkpoint-keep", self.checkpoint_keep.is_some()),
            (
                "--checkpoint-max-bytes",
                self.checkpoint_max_bytes.is_some(),
            ),
        ];
        if required.iter().all(|(_, given)| !given) && self.checkpoint_max_file_bytes.is_none() {
            return Ok(None);
        }
        match (
            &self.checkpoint_root,
            &self.checkpoint_store,
            self.checkpoint_keep,
            self.checkpoint_max_bytes,
        ) {
            (Some(root), Some(store), Some(keep), Some(max_bytes)) => {
                Ok(Some(crate::checkpoint::Settings {
                    root: root.clone(),
                    store: store.clone(),
                    keep,
                    max_bytes,
                    max_file_bytes: self.checkpoint_max_file_bytes,
                }))
            }
            _ => {
                let missing: Vec<&str> = required
                    .iter()
                    .filter(|(_, given)| !given)
                    .map(|(flag, _)| *flag)
                    .collect();
                Err(format!(
                    "checkpoints need --checkpoint-root, --checkpoint-store, --checkpoint-keep and --checkpoint-max-bytes together; missing: {}",
                    missing.join(", ")
                ))
            }
        }
    }

    /// The audit rotation limit to apply, or `None` to never rotate.
    ///
    /// Three inputs, three answers, and the middle one is the reason this is a
    /// method rather than a field read:
    ///
    /// | `--audit-max-bytes` | result |
    /// |---|---|
    /// | absent | [`audit::DEFAULT_MAX_BYTES`](crate::audit::DEFAULT_MAX_BYTES) |
    /// | `0` | `None` — never rotate |
    /// | `N` | `Some(N)` |
    ///
    /// `0` has to mean "unbounded" rather than "rotate immediately", because
    /// rotating at zero bytes would rotate on every single entry and keep
    /// nothing. It is also the escape hatch for an operator who had the old
    /// unbounded behaviour and wants it back.
    pub fn audit_rotation_limit(&self) -> Option<u64> {
        rotation_limit(self.audit_max_bytes_raw)
    }

    /// The log file's rotation limit, read the same way from `--log-max-bytes`.
    pub fn log_rotation_limit(&self) -> Option<u64> {
        rotation_limit(self.log_max_bytes_raw)
    }
}

fn rotation_limit(raw: Option<u64>) -> Option<u64> {
    match raw {
        None => Some(crate::audit::DEFAULT_MAX_BYTES),
        Some(0) => None,
        Some(n) => Some(n),
    }
}

/// Parse command-line arguments.
pub fn parse_args() -> Result<Args, ArgsError> {
    parse_args_from(std::env::args_os())
}

/// Environment variable an enrol token can be given in.
///
/// It is one of [`SERVER_SECRET_ENV`], so a command this server runs does not
/// inherit it.
pub const ENROLL_TOKEN_ENV: &str = "SHELL_TUNNEL_ENROLL_TOKEN";

/// Environment variables that carry this server's own secrets.
///
/// The server reads them; nothing it runs is given them. Every command,
/// action and background process starts with these removed from the
/// environment it inherits. A request that names one in its own `env` sets
/// that value on purpose, and the command gets it.
pub const SERVER_SECRET_ENV: &[&str] = &["SHELL_TUNNEL_API_KEY", ENROLL_TOKEN_ENV];

impl Args {
    /// Settle the enrol token from the flag, the file, or the environment.
    ///
    /// `--enroll-token` and `--enroll-token-file` are refused together while
    /// parsing. Either of them wins over `env` — the value of
    /// [`ENROLL_TOKEN_ENV`] — as `-H` and `-p` win over theirs; an empty
    /// `env` counts as unset. The file's content is the token with
    /// surrounding whitespace removed, so the newline an editor or `echo`
    /// leaves is not part of it, and a file that leaves nothing is refused
    /// rather than read as an empty token.
    pub fn resolve_enroll_token(&mut self, env: Option<OsString>) -> Result<(), ArgsError> {
        if let Some(path) = &self.enroll_token_file {
            let content = std::fs::read_to_string(path).map_err(|e| {
                ArgsError::Unreadable("--enroll-token-file", format!("{}: {e}", path.display()))
            })?;
            let token = content.trim();
            if token.is_empty() {
                return Err(ArgsError::Unreadable(
                    "--enroll-token-file",
                    format!("{}: the file is empty", path.display()),
                ));
            }
            self.enroll_token = Some(token.to_string());
            return Ok(());
        }
        if self.enroll_token.is_some() {
            return Ok(());
        }
        if let Some(value) = env {
            let value = value.into_string().map_err(|_| {
                ArgsError::Unreadable(ENROLL_TOKEN_ENV, "the value is not valid UTF-8".into())
            })?;
            if !value.is_empty() {
                self.enroll_token = Some(value);
            }
        }
        Ok(())
    }
}

/// Parse arguments from an iterator (for testing).
pub fn parse_args_from<I>(args: I) -> Result<Args, ArgsError>
where
    I: IntoIterator<Item = OsString>,
{
    use lexopt::prelude::*;

    let mut result = Args::default();
    let mut parser = lexopt::Parser::from_iter(args);

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                result.help = true;
            }
            Short('V') | Long("version") => {
                result.version = true;
            }
            Short('H') | Long("host") => {
                let value: String = parser.value()?.parse()?;
                result.host = value
                    .parse()
                    .map_err(|_| ArgsError::InvalidValue("host", value))?;
                result.host_explicit = true;
            }
            Short('p') | Long("port") => {
                let value: String = parser.value()?.parse()?;
                result.port = value
                    .parse()
                    .map_err(|_| ArgsError::InvalidValue("port", value))?;
                result.port_explicit = true;
            }
            Short('c') | Long("config") => {
                result.config = Some(parser.value()?.parse()?);
            }
            Short('k') | Long("api-key") => {
                result.api_key = Some(parser.value()?.parse()?);
            }
            Long("no-auth") => {
                result.no_auth = true;
            }
            Long("require-auth") => {
                result.require_auth = true;
            }
            Long("capabilities") => {
                // Comma-separated; may be repeated. Accumulate non-empty entries.
                let value: String = parser.value()?.parse()?;
                result.capabilities.extend(
                    value
                        .split(',')
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                );
            }
            Long("preset") => {
                result.preset = Some(parser.value()?.parse()?);
            }
            Long("no-rate-limit") => {
                result.no_rate_limit = true;
            }
            Long("tunnel") => {
                result.tunnel = true;
            }
            Long("tunnel-command") => {
                result.tunnel_command = Some(parser.value()?.parse()?);
            }
            Long("relay") => {
                result.relay_url = Some(parser.value()?.parse()?);
            }
            Long("enroll-token") => {
                result.enroll_token = Some(parser.value()?.parse()?);
            }
            Long("enroll-token-file") => {
                result.enroll_token_file = Some(parser.value()?.into());
            }
            Long("public-base") => {
                result.public_base = Some(parser.value()?.parse()?);
            }
            Long("panel") => {
                result.panel = Some(parser.value()?.parse()?);
            }
            Long("trusted-proxy") => {
                result.trusted_proxies.push(parser.value()?.parse()?);
            }
            Long("device-name") => {
                result.device_name = Some(parser.value()?.parse()?);
            }
            Long("follow-relay-updates") => {
                result.follow_relay_updates = true;
            }
            Long("tls-cert") => {
                result.tls_cert = Some(parser.value()?.parse()?);
            }
            Long("tls-key") => {
                result.tls_key = Some(parser.value()?.parse()?);
            }
            Long("tls-self-signed") => {
                result.tls_self_signed = true;
            }
            Long("relay-fingerprint") => {
                result.relay_fingerprint = Some(parser.value()?.parse()?);
            }
            Long("relay-ca") => {
                result.relay_ca = Some(parser.value()?.parse()?);
            }
            Long("peer") => {
                result.peer = Some(parser.value()?.parse()?);
            }
            Long("allow-host") => {
                let value: String = parser.value()?.parse()?;
                result.allow_hosts.push(value);
            }
            Long("audit-log") => {
                result.audit_log = Some(parser.value()?.parse()?);
            }
            Long("expose") => {
                result.expose.push(parser.value()?.parse()?);
            }
            Long("actions") => {
                result.actions = Some(parser.value()?.parse()?);
            }
            Long("audit-max-bytes") => {
                let value: String = parser.value()?.parse()?;
                result.audit_max_bytes_raw = Some(
                    value
                        .parse()
                        .map_err(|_| ArgsError::InvalidValue("audit-max-bytes", value))?,
                );
            }
            Long("kill-orphans") => {
                result.kill_orphans = true;
            }
            Long("cors-allow-any") => {
                result.cors_allow_any = true;
            }
            Long("fs-root") => {
                result.fs_root = Some(parser.value()?.parse()?);
            }
            Long("fs-chunk-size") => {
                let value: String = parser.value()?.parse()?;
                result.fs_chunk_size = Some(
                    value
                        .parse()
                        .map_err(|_| ArgsError::InvalidValue("fs-chunk-size", value))?,
                );
            }
            Long("checkpoint-root") => {
                result.checkpoint_root = Some(parser.value()?.parse()?);
            }
            Long("checkpoint-store") => {
                result.checkpoint_store = Some(parser.value()?.parse()?);
            }
            Long("checkpoint-keep") => {
                result.checkpoint_keep = Some(number(&mut parser, "checkpoint-keep")?);
            }
            Long("checkpoint-max-bytes") => {
                result.checkpoint_max_bytes = Some(number(&mut parser, "checkpoint-max-bytes")?);
            }
            Long("checkpoint-max-file-bytes") => {
                result.checkpoint_max_file_bytes =
                    Some(number(&mut parser, "checkpoint-max-file-bytes")?);
            }
            Short('l') | Long("log-level") => {
                result.log_level = Some(parser.value()?.parse()?);
            }
            Long("log-file") => {
                result.log_file = Some(parser.value()?.parse()?);
            }
            Long("log-max-bytes") => {
                let value: String = parser.value()?.parse()?;
                result.log_max_bytes_raw = Some(
                    value
                        .parse()
                        .map_err(|_| ArgsError::InvalidValue("log-max-bytes", value))?,
                );
            }
            #[cfg(feature = "self-update")]
            Long("check-update") => {
                result.check_update = true;
            }
            #[cfg(feature = "self-update")]
            Long("update") => {
                result.update = true;
            }
            #[cfg(feature = "self-update")]
            Long("no-update-check") => {
                result.no_update_check = true;
            }
            // The two positionals are `relay` (relay-server mode) and `connect`
            // (local reverse-proxy mode). Bind address and port keep using -H/-p
            // for `relay`; `connect` does not bind a configurable address at all
            // — it always listens on loopback.
            //
            // Each arm only self-dedups (`connect connect` is the one repeat this
            // guards against) — it deliberately does NOT also guard against the
            // *other* flag, so `connect relay` parses cleanly with both booleans
            // set and falls through to the conflict check below. Cross-guarding
            // here would make `Conflicting("connect", "relay")` unreachable: the
            // second positional would hit the `Value(val) => UnexpectedArgument`
            // arm first and report the wrong error.
            Value(val) if val == "relay" && !result.relay => {
                result.relay = true;
            }
            Value(val) if val == "connect" && !result.connect => {
                result.connect = true;
            }
            Value(val) => {
                return Err(ArgsError::UnexpectedArgument(val.to_string_lossy().into()));
            }
            _ => return Err(arg.unexpected().into()),
        }
    }

    // Two sources for one secret: there is no right answer to which was meant.
    if result.enroll_token.is_some() && result.enroll_token_file.is_some() {
        return Err(ArgsError::Conflicting(
            "--enroll-token",
            "--enroll-token-file",
        ));
    }

    if result.log_max_bytes_raw.is_some() && result.log_file.is_none() {
        return Err(ArgsError::Requires("--log-max-bytes", "--log-file"));
    }

    // A certificate without its key (or the reverse) cannot serve anything, and
    // silently falling back to plaintext would be the opposite of what was asked.
    if result.tls_cert.is_some() != result.tls_key.is_some() {
        return Err(ArgsError::Conflicting("--tls-cert", "--tls-key"));
    }

    // `--tls-self-signed` needs no paths; naming them just says where to put it.
    if result.tls_self_signed && result.tls_cert.is_none() {
        let defaults = (
            std::path::PathBuf::from("shell-tunnel-cert.pem"),
            std::path::PathBuf::from("shell-tunnel-key.pem"),
        );
        result.tls_cert = Some(defaults.0);
        result.tls_key = Some(defaults.1);
    }

    // Relay mode serves devices, not shells: a tunnel would publish the wrong
    // thing entirely.
    if result.relay && (result.tunnel || result.tunnel_command.is_some()) {
        return Err(ArgsError::Conflicting("relay", "--tunnel"));
    }
    if result.panel.is_some() && !result.relay {
        return Err(ArgsError::Requires("--panel", "relay"));
    }
    if !result.trusted_proxies.is_empty() && !result.relay {
        return Err(ArgsError::Requires("--trusted-proxy", "relay"));
    }
    if result.relay_url.is_some() && result.tunnel {
        return Err(ArgsError::Conflicting("--relay", "--tunnel"));
    }
    if result.relay_url.is_some() && result.tunnel_command.is_some() {
        return Err(ArgsError::Conflicting("--relay", "--tunnel-command"));
    }

    // connect mode is a third top-level mode: it shares nothing with the
    // gateway or the relay server, so nothing that configures either of those
    // makes sense alongside it.
    if result.connect && result.relay {
        return Err(ArgsError::Conflicting("connect", "relay"));
    }
    if result.connect && (result.tunnel || result.tunnel_command.is_some()) {
        return Err(ArgsError::Conflicting("connect", "--tunnel"));
    }
    // The design commits to an ephemeral, unnamed device: a stable name is
    // meaningless for a process that exists for one invocation and leaves no
    // URL worth remembering. Accepting the flag and silently ignoring it
    // would be exactly the silent failure this project's conventions refuse.
    if result.connect && result.device_name.is_some() {
        return Err(ArgsError::Conflicting("connect", "--device-name"));
    }
    if result.connect && result.follow_relay_updates {
        return Err(ArgsError::Conflicting("connect", "--follow-relay-updates"));
    }
    // A local proxy by name: nothing publishes it, so a non-default bind
    // address is a user error worth naming rather than silently accepting.
    if result.connect && result.host_explicit {
        return Err(ArgsError::Conflicting("connect", "-H/--host"));
    }

    // Reachability paths are mutually exclusive: two tunnels would each publish
    // a different public URL for the same server, and only one can be reported.
    if result.tunnel && result.tunnel_command.is_some() {
        return Err(ArgsError::Conflicting("--tunnel", "--tunnel-command"));
    }

    Ok(result)
}

/// Print help message.
pub fn print_help() {
    let version = env!("CARGO_PKG_VERSION");

    // Update flags exist only when compiled with the `self-update` feature.
    #[cfg(feature = "self-update")]
    let update_opts = "        --check-update      Check for updates and exit\n        --update            Download and install latest version\n        --no-update-check   Disable automatic update check on startup\n";
    #[cfg(not(feature = "self-update"))]
    let update_opts = "";

    #[cfg(feature = "self-update")]
    let update_examples = "\n    # Check for updates\n    shell-tunnel --check-update\n\n    # Self-update to latest version\n    shell-tunnel --update\n";
    #[cfg(not(feature = "self-update"))]
    let update_examples = "";

    println!(
        r#"shell-tunnel {version}
Ultra-lightweight remote shell gateway with a REST/WebSocket API

USAGE:
    shell-tunnel [OPTIONS]              Serve a shell gateway
    shell-tunnel relay [OPTIONS]        Serve a relay that devices dial out to
    shell-tunnel connect [OPTIONS]      Forward one relay-attached device's
                                         traffic to a local port

OPTIONS:
    -H, --host <ADDR>       Host address to bind [default: 127.0.0.1]
    -p, --port <PORT>       Port to listen on [default: 3000]
    -c, --config <FILE>     Path to configuration file (JSON)
    -k, --api-key <KEY>     API key callers present to run commands here. Adds to
                            any keys a config file lists rather than replacing
                            them; edit the file to retire a key
    -l, --log-level <LVL>   Log level (error, warn, info, debug, trace)
        --log-file <FILE>   Also write the log to this file. For a service or a
                            scheduled task, where nothing keeps stderr
        --log-max-bytes <N> Rotate the log file past this size, keeping one
                            generation; 0 never rotates [default: 67108864]
        --no-auth           Disable authentication (refused when reachable)
        --require-auth      Require auth, auto-generating an API key if none given
                            and printing it on stdout (never in the log, which a
                            log level can silence)
        --capabilities <C>  Scope issued token(s): comma-separated capabilities
                            (e.g. exec,session.read). Default: full-control, or
                            operator when the server is reachable
        --preset <NAME>     Scope issued token(s) by role preset
                            (operator | file-write | file-read | full-control)
        --no-rate-limit     Disable rate limiting. No X-RateLimit-* headers are
                            then sent — there is no budget to report. On a relay
                            it also drops the only thing bounding guesses at the
                            enrol token, which the relay warns about at startup
        --tunnel            Expose publicly via a Cloudflare quick tunnel
                            (requires `cloudflared`; implies authentication)
        --tunnel-command <C>
                            Expose publicly by running an arbitrary tunnel
                            command (ngrok, bore, frp, ...); its printed URL
                            is used. Implies authentication
        --relay <URL>       Attach to a self-hosted relay (dial out, no inbound
                            port). Needs the relay's enrol token, from
                            --enroll-token-file, SHELL_TUNNEL_ENROLL_TOKEN or
                            --enroll-token (visible to `ps`); implies
                            authentication. The local port is chosen for you
                            unless -p says otherwise
        --device-name <N>   Claim a stable name on the relay, so the device URL
                            survives reconnects [default: this machine's name]
        --follow-relay-updates
                            Update to the version the relay runs, from its
                            release (checksum-verified; signature-checked on
                            Windows), once nothing is in flight. Needs a fixed
                            API key; on Windows, a supervisor that restarts
                            this process [default: off]
        --relay-fingerprint <FP>
                            Expect exactly this certificate from the relay, as
                            printed by `shell-tunnel relay --tls-self-signed`.
                            Nothing to copy but the string, and the certificate
                            need not name the address being dialled
        --relay-ca <FILE>   Also trust this PEM authority when dialling a relay
                            (the alternative to a fingerprint, for a private CA)
        --allow-host <HOST> Also answer to this host name. A loopback-bound
                            server that is not published otherwise answers only
                            to localhost, which is what stops DNS rebinding.
                            Published, nothing is host-checked. Repeatable
        --audit-log <FILE>  Append executions, denied requests, and file
                            operations to this file (JSON per line; the token
                            itself is never written)
                            [default: off; shell-tunnel-audit.jsonl when reachable]
        --audit-max-bytes <N>
                            Rotate the audit trail to <FILE>.1 past this size,
                            keeping one generation. 0 never rotates
                            [default: 67108864 (64 MiB)]
        --kill-orphans      Kill anything a command leaves running when the
                            command ends. Off by default, because a daemon
                            started on purpose is meant to outlive the request
        --cors-allow-any    Allow any CORS origin (opt-in; for browser UIs).
                            With authentication off this also lets any web page
                            run commands; without it such a server refuses
                            pages of other origins
        --fs-root <PATH>    Confine the file API to this directory. Without it
                            the API reaches everything this account can
        --actions <FILE>    Serve the named actions defined in this JSON file.
                            A token granted `action:<id>` (or `action:*`) runs
                            those and nothing else — no shell, typed parameters
        --expose <NAME=URL> Pass /x/NAME/... to a loopback HTTP service, e.g.
                            llm=http://127.0.0.1:8080. Repeatable. The caller
                            sends this server's key in X-Shell-Tunnel-Key;
                            Authorization goes to the service untouched. Needs
                            `expose:NAME` or `expose:*`, which `operator` lacks
        --fs-chunk-size <N> Upload chunk size advertised to callers, in bytes.
                            Default 4194304; 262144 when --relay is given,
                            because a relayed chunk must also finish inside the
                            relay's 120s request deadline
        --checkpoint-root <DIR>
                            Save this folder on request, under
                            /api/v1/checkpoints, and bring it back to what was
                            saved. Needs the next three flags, and a token
                            granted `checkpoint`, or `checkpoint.restore` to
                            bring it back, which removes files. With --fs-root
                            the folder must lie inside it
        --checkpoint-store <DIR>
                            Where checkpoints are kept: an empty or new
                            directory outside the folder (and outside
                            --fs-root), used by one server at a time
        --checkpoint-keep <N>
                            How many checkpoints are kept; the oldest make way
        --checkpoint-max-bytes <N>
                            How many bytes of file content the store holds
        --checkpoint-max-file-bytes <N>
                            Leave out files larger than this, listing them
                            [default: whatever fits the store]

TLS OPTIONS (with `relay`):
        --tls-self-signed   Serve HTTPS with a self-signed certificate,
                            generating one on first run and reusing it after.
                            Needs no paths; devices trust it with the
                            --relay-fingerprint the banner prints. Its names are
                            fixed when it is generated, so adding --public-base
                            later does not add that name — the banner says which
                            names it actually covers
        --tls-cert <FILE>   PEM certificate chain [default with --tls-self-signed:
                            shell-tunnel-cert.pem]
        --tls-key <FILE>    PEM private key matching the certificate

                            A gateway does not serve HTTPS and refuses these
                            flags at startup: reach it through a tunnel or a
                            relay, which carry their own TLS, or put a reverse
                            proxy in front. Its own socket is plaintext.
                            With a proxy, pass --require-auth: the proxy does
                            not change the bind address, so a loopback-bound
                            gateway still counts itself local and leaves
                            authentication off while the proxy publishes it.
                            Forget it and the server warns once, on the first
                            request carrying a proxy header — but a proxy that
                            forwards none of them leaves nothing to warn about

RELAY OPTIONS (with `relay`):
        --enroll-token <T>  Secret devices present to attach to this relay
                            (generated if unset). Distinct from --api-key, which
                            is what callers present to a device. Anyone who can
                            list processes on this machine can read it here
        --enroll-token-file <FILE>
                            Read the enrol token from this file instead
                            (surrounding whitespace ignored). A device and
                            `connect` take it too
        --public-base <URL> Public base URL of this relay. A URL with no port
                            uses this relay's listen port; name a port only when
                            a proxy remaps it [default: http://<bind address>]
        --panel <PORT>      Serve a status page on http://127.0.0.1:<PORT>/:
                            which devices are attached, and when others left.
                            Only this machine reaches it, and it asks for no
                            credentials: anyone who can use this machine can read
                            device names and addresses there
        --trusted-proxy <IP>
                            A reverse proxy in front of this relay, by the
                            address it connects from (repeatable). The
                            X-Forwarded-For it sends then tells callers and
                            devices apart; without this they all count as the
                            proxy. Anything that can connect from that address
                            can name any caller, so for 127.0.0.1 that is every
                            process on this machine

CONNECT OPTIONS (with `connect`):
        --peer <DEVICE>     Forward every request to this device, through the
                            same relay named by --relay

OTHER OPTIONS:
{update_opts}    -h, --help              Print help
    -V, --version           Print version

ENVIRONMENT VARIABLES:
    SHELL_TUNNEL_HOST       Bind address, unless -H names one
    SHELL_TUNNEL_PORT       Port, unless -p names one
    SHELL_TUNNEL_API_KEY    Adds an API key and turns auth on. Keys from the
                            config file stay valid alongside it
    SHELL_TUNNEL_ENROLL_TOKEN
                            The enrol token, unless --enroll-token or
                            --enroll-token-file gives one
    SHELL_TUNNEL_LOG_LEVEL  Log level (overrides config)
    RUST_LOG                Alternative log level setting
    SHELL_TUNNEL_API_KEY and SHELL_TUNNEL_ENROLL_TOKEN are not passed on to the
    commands this server runs.

EXAMPLES:
    # Start with defaults (localhost:3000, no auth)
    shell-tunnel

    # Start on all interfaces with API key
    shell-tunnel -H 0.0.0.0 -p 8080 -k my-secret-key

    # Start with config file
    shell-tunnel -c /etc/shell-tunnel/config.json

    # Development mode (no security)
    shell-tunnel --no-auth --no-rate-limit

    # Publish on the internet with a generated key (no account needed)
    shell-tunnel --tunnel

    # Publish using a different tunnel client
    shell-tunnel --tunnel-command "ngrok http 3000"

    # Attach to a relay under a stable name
    shell-tunnel --relay https://relay.example.com --enroll-token <t> --device-name box

    # Reach one relay-attached device through a local port
    shell-tunnel connect --relay https://relay.example.com --enroll-token <t> --peer box1

    # Run a relay with HTTPS, generating a certificate on first run.
    # --public-base names the host; the URL uses this relay's port (8443).
    shell-tunnel relay -H 0.0.0.0 -p 8443 --tls-self-signed --public-base https://relay.example.com

    # Behind a proxy that forwards 443 here, name the port devices dial
    shell-tunnel relay -H 0.0.0.0 -p 8443 --public-base https://relay.example.com:443

    # Issue a token that can only read files, confined to one directory
    shell-tunnel -k readonly-key --preset file-read --fs-root /srv/deploy

    # Issue a token scoped to specific capabilities
    shell-tunnel -k ci-key --capabilities exec,session.read
{update_examples}"#
    );
}

/// Print version.
pub fn print_version() {
    println!("shell-tunnel {}", env!("CARGO_PKG_VERSION"));
}

/// Argument parsing errors.
#[derive(Debug)]
pub enum ArgsError {
    /// Lexopt parsing error.
    Lexopt(lexopt::Error),
    /// Invalid argument value.
    InvalidValue(&'static str, String),
    /// Unexpected positional argument.
    UnexpectedArgument(String),
    /// Two mutually exclusive flags were given.
    Conflicting(&'static str, &'static str),
    /// A flag or variable named a source that could not be used: its name,
    /// then what went wrong.
    Unreadable(&'static str, String),
    /// The first flag does nothing without the second.
    Requires(&'static str, &'static str),
}

impl std::fmt::Display for ArgsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lexopt(e) => write!(f, "{}", e),
            Self::InvalidValue(name, value) => {
                write!(f, "invalid value for --{}: '{}'", name, value)
            }
            Self::UnexpectedArgument(arg) => {
                write!(f, "unexpected argument: '{}'", arg)
            }
            Self::Conflicting(a, b) if a.starts_with("--tls") => {
                write!(f, "{} and {} must be given together", a, b)
            }
            Self::Conflicting(a, b) => {
                write!(f, "{} and {} cannot be used together", a, b)
            }
            Self::Unreadable(name, why) => write!(f, "cannot read {name}: {why}"),
            Self::Requires(flag, needed) => write!(f, "{flag} needs {needed}"),
        }
    }
}

impl std::error::Error for ArgsError {}

impl From<lexopt::Error> for ArgsError {
    fn from(e: lexopt::Error) -> Self {
        Self::Lexopt(e)
    }
}

/// The value of a flag that takes a number.
fn number<T: std::str::FromStr>(
    parser: &mut lexopt::Parser,
    flag: &'static str,
) -> Result<T, ArgsError> {
    use lexopt::ValueExt;
    let value: String = parser.value()?.string()?;
    value
        .parse()
        .map_err(|_| ArgsError::InvalidValue(flag, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(args: &[&str]) -> Vec<OsString> {
        std::iter::once("shell-tunnel")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn test_connect_subcommand() {
        let result = parse_args_from(args(&[
            "connect",
            "--relay",
            "https://relay.example.com",
            "--enroll-token",
            "t",
            "--peer",
            "box1",
        ]))
        .unwrap();
        assert!(result.connect);
        assert!(!result.relay);
        assert_eq!(result.peer, Some("box1".to_string()));
    }

    #[test]
    fn test_connect_and_relay_conflict() {
        let err = parse_args_from(args(&["connect", "relay"])).unwrap_err();
        assert!(matches!(err, ArgsError::Conflicting("connect", "relay")));
    }

    #[test]
    fn test_connect_and_tunnel_conflict() {
        let err = parse_args_from(args(&["connect", "--tunnel"])).unwrap_err();
        assert!(matches!(err, ArgsError::Conflicting("connect", "--tunnel")));
    }

    #[test]
    fn follow_relay_updates_is_off_unless_asked_and_refused_by_connect() {
        assert!(!parse_args_from(args(&[])).unwrap().follow_relay_updates);
        assert!(
            parse_args_from(args(&["--follow-relay-updates"]))
                .unwrap()
                .follow_relay_updates
        );
        let err = parse_args_from(args(&["connect", "--follow-relay-updates"])).unwrap_err();
        assert!(matches!(
            err,
            ArgsError::Conflicting("connect", "--follow-relay-updates")
        ));
    }

    #[test]
    fn test_connect_and_device_name_conflict() {
        let err = parse_args_from(args(&["connect", "--device-name", "x"])).unwrap_err();
        assert!(matches!(
            err,
            ArgsError::Conflicting("connect", "--device-name")
        ));
    }

    #[test]
    fn test_connect_and_explicit_host_conflict() {
        let err = parse_args_from(args(&["connect", "-H", "0.0.0.0"])).unwrap_err();
        assert!(matches!(
            err,
            ArgsError::Conflicting("connect", "-H/--host")
        ));
    }

    #[test]
    fn test_default_args() {
        let result = parse_args_from(args(&[])).unwrap();
        assert_eq!(result.host.to_string(), "127.0.0.1");
        assert_eq!(result.port, 3000);
        assert!(!result.no_auth);
    }

    #[test]
    fn test_host_port() {
        let result = parse_args_from(args(&["-H", "0.0.0.0", "-p", "8080"])).unwrap();
        assert_eq!(result.host.to_string(), "0.0.0.0");
        assert_eq!(result.port, 8080);
    }

    #[test]
    fn test_long_options() {
        let result = parse_args_from(args(&["--host", "192.168.1.1", "--port", "9000"])).unwrap();
        assert_eq!(result.host.to_string(), "192.168.1.1");
        assert_eq!(result.port, 9000);
    }

    /// The token file, with what an editor leaves around it.
    fn token_file(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("enroll-token");
        std::fs::write(&path, content).expect("write token file");
        (dir, path)
    }

    fn resolved(argv: &[&str], env: Option<&str>) -> Result<Args, ArgsError> {
        let mut parsed = parse_args_from(args(argv))?;
        parsed.resolve_enroll_token(env.map(OsString::from))?;
        Ok(parsed)
    }

    #[test]
    fn an_enrol_token_file_is_read_without_its_line_ending() {
        let (_dir, path) = token_file("s3cret-token\r\n");
        let parsed = resolved(&["--enroll-token-file", path.to_str().unwrap()], None).unwrap();
        assert_eq!(parsed.enroll_token.as_deref(), Some("s3cret-token"));
    }

    #[test]
    fn an_empty_enrol_token_file_is_refused_not_read_as_an_empty_token() {
        let (_dir, path) = token_file(" \n");
        let err = resolved(&["--enroll-token-file", path.to_str().unwrap()], None).unwrap_err();
        assert!(
            err.to_string().contains("the file is empty"),
            "the refusal must say why: {err}"
        );
    }

    #[test]
    fn an_unreadable_enrol_token_file_names_the_flag_and_the_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no-such-file");
        let err = resolved(&["--enroll-token-file", missing.to_str().unwrap()], None).unwrap_err();
        let text = err.to_string();
        assert!(
            text.starts_with("cannot read --enroll-token-file: "),
            "{text}"
        );
        assert!(text.contains("no-such-file"), "{text}");
    }

    #[test]
    fn the_enrol_token_flag_and_file_are_refused_together() {
        let (_dir, path) = token_file("a");
        let err = parse_args_from(args(&[
            "--enroll-token",
            "b",
            "--enroll-token-file",
            path.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ArgsError::Conflicting("--enroll-token", "--enroll-token-file")
        ));
    }

    #[test]
    fn the_enrol_token_comes_from_the_environment_when_no_flag_gives_it() {
        let parsed = resolved(&["relay"], Some("from-env")).unwrap();
        assert_eq!(parsed.enroll_token.as_deref(), Some("from-env"));
        let parsed = resolved(&["relay"], Some("")).unwrap();
        assert_eq!(
            parsed.enroll_token, None,
            "an empty variable counts as unset"
        );
    }

    #[test]
    fn a_flag_or_a_file_wins_over_the_environment() {
        let parsed = resolved(&["--enroll-token", "from-flag"], Some("from-env")).unwrap();
        assert_eq!(parsed.enroll_token.as_deref(), Some("from-flag"));
        let (_dir, path) = token_file("from-file\n");
        let parsed = resolved(
            &["--enroll-token-file", path.to_str().unwrap()],
            Some("from-env"),
        )
        .unwrap();
        assert_eq!(parsed.enroll_token.as_deref(), Some("from-file"));
    }

    #[test]
    fn test_api_key() {
        let result = parse_args_from(args(&["-k", "my-secret"])).unwrap();
        assert_eq!(result.api_key, Some("my-secret".to_string()));
    }

    #[test]
    fn test_config_file() {
        let result = parse_args_from(args(&["-c", "/etc/config.json"])).unwrap();
        assert_eq!(result.config, Some(PathBuf::from("/etc/config.json")));
    }

    #[test]
    fn test_no_auth() {
        let result = parse_args_from(args(&["--no-auth"])).unwrap();
        assert!(result.no_auth);
    }

    #[test]
    fn test_require_auth() {
        let result = parse_args_from(args(&["--require-auth"])).unwrap();
        assert!(result.require_auth);
        assert!(!Args::default().require_auth);
    }

    #[test]
    fn test_no_rate_limit() {
        let result = parse_args_from(args(&["--no-rate-limit"])).unwrap();
        assert!(result.no_rate_limit);
    }

    #[test]
    fn test_capabilities_csv() {
        let result = parse_args_from(args(&["--capabilities", "exec,session.read"])).unwrap();
        assert_eq!(result.capabilities, vec!["exec", "session.read"]);
        assert!(Args::default().capabilities.is_empty());
    }

    #[test]
    fn test_capabilities_trims_and_ignores_blanks() {
        let result = parse_args_from(args(&["--capabilities", " exec , , session.read "])).unwrap();
        assert_eq!(result.capabilities, vec!["exec", "session.read"]);
    }

    #[test]
    fn test_capabilities_repeated_accumulate() {
        let result = parse_args_from(args(&[
            "--capabilities",
            "exec",
            "--capabilities",
            "session.read,session.manage",
        ]))
        .unwrap();
        assert_eq!(
            result.capabilities,
            vec!["exec", "session.read", "session.manage"]
        );
    }

    #[test]
    fn test_preset() {
        let result = parse_args_from(args(&["--preset", "operator"])).unwrap();
        assert_eq!(result.preset, Some("operator".to_string()));
        assert!(Args::default().preset.is_none());
    }

    #[test]
    fn test_help_flag() {
        let result = parse_args_from(args(&["-h"])).unwrap();
        assert!(result.help);

        let result = parse_args_from(args(&["--help"])).unwrap();
        assert!(result.help);
    }

    #[test]
    fn test_version_flag() {
        let result = parse_args_from(args(&["-V"])).unwrap();
        assert!(result.version);

        let result = parse_args_from(args(&["--version"])).unwrap();
        assert!(result.version);
    }

    #[test]
    fn the_log_file_limit_needs_a_log_file_and_zero_means_never() {
        let parse = |args: &[&str]| {
            parse_args_from(
                std::iter::once("shell-tunnel")
                    .chain(args.iter().copied())
                    .map(OsString::from),
            )
        };
        assert!(matches!(
            parse(&["--log-max-bytes", "5"]),
            Err(ArgsError::Requires("--log-max-bytes", "--log-file"))
        ));
        let limit = |args: &[&str]| parse(args).unwrap().log_rotation_limit();
        assert_eq!(
            limit(&["--log-file", "x.log"]),
            Some(crate::audit::DEFAULT_MAX_BYTES)
        );
        assert_eq!(
            limit(&["--log-file", "x.log", "--log-max-bytes", "0"]),
            None
        );
        assert_eq!(
            limit(&["--log-file", "x.log", "--log-max-bytes", "5"]),
            Some(5)
        );
    }

    #[test]
    fn test_log_level() {
        let result = parse_args_from(args(&["-l", "debug"])).unwrap();
        assert_eq!(result.log_level, Some("debug".to_string()));
    }

    #[test]
    fn test_invalid_port() {
        let result = parse_args_from(args(&["-p", "invalid"]));
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_host() {
        let result = parse_args_from(args(&["-H", "not-an-ip"]));
        assert!(result.is_err());
    }

    #[test]
    fn test_combined_options() {
        let result = parse_args_from(args(&[
            "-H",
            "0.0.0.0",
            "-p",
            "8080",
            "-k",
            "secret",
            "-l",
            "debug",
            "--no-rate-limit",
        ]))
        .unwrap();

        assert_eq!(result.host.to_string(), "0.0.0.0");
        assert_eq!(result.port, 8080);
        assert_eq!(result.api_key, Some("secret".to_string()));
        assert_eq!(result.log_level, Some("debug".to_string()));
        assert!(result.no_rate_limit);
        assert!(!result.no_auth);
    }

    #[test]
    fn test_tunnel_flag() {
        let result = parse_args_from(vec![
            OsString::from("shell-tunnel"),
            OsString::from("--tunnel"),
        ])
        .unwrap();
        assert!(result.tunnel);
        assert!(result.tunnel_command.is_none());
    }

    #[test]
    fn test_tunnel_command_flag() {
        let result = parse_args_from(vec![
            OsString::from("shell-tunnel"),
            OsString::from("--tunnel-command"),
            OsString::from("ngrok http 3000"),
        ])
        .unwrap();
        assert_eq!(result.tunnel_command.as_deref(), Some("ngrok http 3000"));
        assert!(!result.tunnel);
    }

    #[test]
    fn test_tunnel_paths_are_mutually_exclusive() {
        let err = parse_args_from(vec![
            OsString::from("shell-tunnel"),
            OsString::from("--tunnel"),
            OsString::from("--tunnel-command"),
            OsString::from("bore local 3000 --to bore.pub"),
        ])
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--tunnel"), "{msg}");
        assert!(msg.contains("cannot be used together"), "{msg}");
    }

    #[test]
    fn test_no_tunnel_by_default() {
        let result = parse_args_from(vec![OsString::from("shell-tunnel")]).unwrap();
        assert!(!result.tunnel);
        assert!(result.tunnel_command.is_none());
    }

    /// The three inputs and the three answers, with `0` singled out.
    ///
    /// `0` meaning "never rotate" is the whole reason `audit_rotation_limit`
    /// exists. Read as a plain size it would mean "rotate past zero bytes",
    /// which rotates on every entry and keeps nothing — a trail that silently
    /// retains one line is worse than one that is switched off, because it still
    /// looks like a trail.
    #[test]
    fn the_audit_rotation_limit_maps_absent_zero_and_a_size_differently() {
        let absent = parse_args_from(vec![OsString::from("shell-tunnel")]).unwrap();
        assert_eq!(
            absent.audit_rotation_limit(),
            Some(crate::audit::DEFAULT_MAX_BYTES),
            "an operator who said nothing gets the bounded default"
        );

        let zero = parse_args_from(vec![
            OsString::from("shell-tunnel"),
            OsString::from("--audit-max-bytes"),
            OsString::from("0"),
        ])
        .unwrap();
        assert_eq!(
            zero.audit_rotation_limit(),
            None,
            "0 is the opt-out to the old unbounded behaviour, not a zero-byte limit"
        );

        let sized = parse_args_from(vec![
            OsString::from("shell-tunnel"),
            OsString::from("--audit-max-bytes"),
            OsString::from("4096"),
        ])
        .unwrap();
        assert_eq!(sized.audit_rotation_limit(), Some(4096));
    }
}
