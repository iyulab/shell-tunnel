//! Shell-tunnel binary entry point.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use shell_tunnel::config::{Posture, PublicExposure};
use shell_tunnel::relay::{serve_relay_with_panel, RelayConfig};
use shell_tunnel::security::CapabilitySet;
use shell_tunnel::tunnel::{self, TunnelHandle};
use shell_tunnel::{logging, parse_args, print_help, print_version, Args, Config};
use tracing::{info, warn};

#[cfg(windows)]
mod winservice;

/// A banner line, written to stdout without dying if nobody is reading it.
///
/// `println!` panics when the write fails, and that is the right answer for a
/// command that prints its result and exits — the output *was* the job. This
/// process serves afterwards, and the banner is only how it introduces itself,
/// so the same panic takes down a running server because whoever was reading
/// its stdout went away first: a log shipper restarting, a `| head` in a
/// wrapper script, a supervisor rotating a pipe. The operating guide's own
/// service recipes put a long-lived consumer on that pipe. An operator cannot
/// defend against that from outside the process, so a failed banner line is
/// dropped instead of raised — losing a line of introduction costs nothing
/// beside losing the server.
///
/// Measured, not assumed: the panic is
/// `failed printing to stdout: The pipe is being closed. (os error 232)`, and
/// it killed the process mid-banner while a test harness closed the read end
/// early (cycle-60). `shell-tunnel | head -1` does not reproduce it — `head`
/// keeps the pipe open until it exits — which is why the guard below closes
/// the read end outright.
///
/// Only the writes this process makes while it is serving, or about to serve,
/// go through here. The startup refusals write to stderr and exit on the next
/// line: nothing is left running for a panic there to take down.
macro_rules! outln {
    () => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout().lock());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout().lock(), $($arg)*);
    }};
}

/// As [`outln!`], for the notes a running process writes to stderr.
macro_rules! errln {
    () => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

/// How a run ended: the process's exit status, and whether the ending was a
/// failure a service manager should answer by restarting.
///
/// The two are separate because one ending is neither success nor failure: a
/// device another process has replaced exits with [`EXIT_SUPERSEDED`] so its
/// caller can tell, and must *not* be restarted — a restarted device takes its
/// name back, and the two then replace each other for as long as both run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub failed: bool,
}

impl Exit {
    const SUCCESS: Exit = Exit {
        code: 0,
        failed: false,
    };
    /// The ending of a run that did not do its job.
    const FAILURE: Exit = Exit {
        code: 1,
        failed: true,
    };
}

/// The exit status of a device that stopped because another process attached
/// to the relay under its name.
///
/// Distinct from `1` so a service manager can be told not to restart it —
/// systemd's `RestartPreventExitStatus=3`. `2` is already the startup
/// refusals' status.
const EXIT_SUPERSEDED: i32 = 3;

/// The exit status of a device that ended so its supervisor would start the
/// newer binary it just put in place (Windows; Unix restarts in place).
///
/// A failure on purpose: a supervisor's restart policy is what brings the
/// device back, and every supervisor restarts a failure.
#[cfg(all(feature = "self-update", feature = "relay-client"))]
const EXIT_UPDATED: i32 = 4;

/// How long a stopping runtime may wait for work still in flight — a command
/// holding a blocking thread — before the process ends anyway.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

fn main() {
    // Parse command-line arguments
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("Error: {}", e);
            eprintln!("Use --help for usage information");
            std::process::exit(1);
        }
    };

    // Handle help and version flags
    if args.help {
        print_help();
        return;
    }

    if args.version {
        print_version();
        return;
    }

    // Handle update commands (only compiled with the `self-update` feature).
    // These must run before the async runtime exists: the updater's HTTP
    // client is a blocking one, and creating and dropping it inside a runtime
    // is the panic that took `--check-update` down with it.
    #[cfg(feature = "self-update")]
    {
        use shell_tunnel::update;

        if args.check_update {
            match update::check_update() {
                Ok(info) => {
                    println!("Current version: {}", info.current);
                    println!("Latest version:  {}", info.latest);
                    if info.update_available {
                        println!("\nUpdate available! Run with --update to install.");
                    } else {
                        println!("\nYou are running the latest version.");
                    }
                }
                Err(e) => {
                    eprintln!("Failed to check for updates: {}", e);
                    std::process::exit(1);
                }
            }
            return;
        }

        if args.update {
            println!("Checking for updates...");
            match update::self_update() {
                Ok(true) => {
                    println!("Successfully updated! Please restart shell-tunnel.");
                }
                Ok(false) => {
                    println!("Already running the latest version.");
                }
                Err(e) => {
                    eprintln!("Update failed: {}", e);
                    std::process::exit(1);
                }
            }
            return;
        }
    }

    // Started by the Windows service control manager, the process has to
    // speak its protocol or be killed 30 seconds in; started anywhere else,
    // this hands the arguments straight back.
    #[cfg(windows)]
    let args = match winservice::run_if_service(args, serve) {
        Ok(exit) => std::process::exit(exit.code),
        Err(args) => *args,
    };

    let exit = serve(args, None);
    if exit.code != 0 {
        std::process::exit(exit.code);
    }
}

/// Serve until the mode's work is done, or until `stop` fires.
///
/// Everything past the update paths serves connections, so the async runtime
/// starts here, once those blocking paths have returned. `stop` is how a
/// service manager that asks rather than kills ends the process; a console
/// run has none and ends the way it always has.
fn serve(mut args: Args, stop: Option<Arc<tokio::sync::Notify>>) -> Exit {
    // Here rather than in `parse_args`: a Windows service has moved to its
    // executable's folder by now (`winservice`), and a relative
    // `--enroll-token-file` is meant from there, as `--audit-log` and a config
    // file are. Read in `main`, it resolved against System32.
    if let Err(e) = args.resolve_enroll_token(std::env::var_os(shell_tunnel::cli::ENROLL_TOKEN_ENV))
    {
        errln!("Error: {e}");
        return Exit::FAILURE;
    }
    // Only a service is known to be one here, and a refusal has to end it as a
    // failure the SCM records rather than by exiting under it.
    #[cfg(all(windows, feature = "self-update", feature = "relay-client"))]
    if args.follow_relay_updates && stop.is_some() {
        if let Some(lines) = service_follow_refusal(
            &winservice::service_name(),
            winservice::restarts_on_failure(),
        ) {
            for line in lines {
                errln!("{line}");
                tracing::error!("{line}");
            }
            return Exit::FAILURE;
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            errln!("Error: could not start the async runtime: {e}");
            return Exit::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        match stop {
            Some(stop) => tokio::select! {
                result = async_main(args) => result,
                () = stop.notified() => {
                    info!("stop requested by the service manager");
                    Ok(())
                }
            },
            None => async_main(args).await,
        }
    });
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    exit_for(result)
}

/// The exit a finished run reports, with its reason written to stderr.
///
/// Said in the program's own words — a `Debug` dump of the error enum is what
/// returning it from `main` used to print.
fn exit_for(result: shell_tunnel::Result<()>) -> Exit {
    match result {
        Ok(()) => Exit::SUCCESS,
        Err(e @ shell_tunnel::ShellTunnelError::Superseded { .. }) => {
            errln!("{e}");
            Exit {
                code: EXIT_SUPERSEDED,
                failed: false,
            }
        }
        #[cfg(all(feature = "self-update", feature = "relay-client"))]
        Err(e @ shell_tunnel::ShellTunnelError::Updated) => {
            errln!("{e}");
            Exit {
                code: EXIT_UPDATED,
                failed: true,
            }
        }
        Err(e) => {
            errln!("Error: {e}");
            Exit::FAILURE
        }
    }
}

async fn async_main(args: Args) -> shell_tunnel::Result<()> {
    // Relay mode serves devices rather than shells, so it shares only the
    // bind/logging vocabulary with the gateway and returns before any of the
    // gateway's own configuration is resolved.
    if args.relay {
        return run_relay(&args).await;
    }

    // connect mode forwards to one device over the relay's existing public
    // path; it shares no configuration with the gateway, so it returns here
    // exactly as relay-server mode does.
    if args.connect {
        #[cfg(not(feature = "relay-client"))]
        {
            eprintln!("Configuration error: this build has no relay client.");
            eprintln!("Rebuild with `--features relay-client`.");
            std::process::exit(1);
        }
        #[cfg(feature = "relay-client")]
        {
            let relay_url = match args.relay_url.clone() {
                Some(url) => url,
                None => {
                    eprintln!("Configuration error: connect requires --relay");
                    std::process::exit(1);
                }
            };
            let enroll_token = match args.enroll_token.clone() {
                Some(token) => token,
                None => {
                    eprintln!("Configuration error: connect requires --enroll-token (or --enroll-token-file, or SHELL_TUNNEL_ENROLL_TOKEN)");
                    std::process::exit(1);
                }
            };
            let peer = match args.peer.clone() {
                Some(peer) => peer,
                None => {
                    eprintln!("Configuration error: connect requires --peer");
                    std::process::exit(1);
                }
            };

            // Mirrors run_relay's own startup (main.rs:742-743): connect
            // dispatches before the gateway path's logging::init() call, so
            // every tracing:: line inside relay::client::run / send_to_relay
            // / connect's idle-shutdown watchdog would be silently dropped —
            // no subscriber installed, nothing panics, nothing prints —
            // unless this dispatch installs one itself first.
            start_logging(&args, args.log_level.as_deref().unwrap_or("info"));

            let config = shell_tunnel::relay::client::RelayClientConfig {
                relay_url,
                enroll_token,
                local: "127.0.0.1:1".parse().expect("valid placeholder addr"),
                label: None,
                device_name: None,
                fingerprint: args.relay_fingerprint.clone(),
                ca_file: args.relay_ca.clone(),
                events: None,
                // `connect` is its own role, not a device other devices
                // should be able to punch into — see the field's own doc
                // comment on `RelayClientConfig`.
                serve_direct_requests: false,
                direct_events: None,
                // `connect` fronts no local server of its own.
                local_hop_token: None,
                activity: None,
            };
            let local_port = if args.port_explicit { args.port } else { 0 };

            // serve_until_idle only reports the bound address on this
            // channel — printing the banner is main.rs's job, the same
            // division `RelayClientConfig::events` already draws for the
            // relay-attach path (see connect::serve's own doc comment).
            let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                if let Ok(addr) = bound_rx.await {
                    outln!("connect: forwarding http://{addr}/d/{peer}/... to {peer}");
                }
            });
            let peer_for_serve = args.peer.clone().expect("checked above");
            return shell_tunnel::connect::serve_until_idle(
                config,
                peer_for_serve,
                local_port,
                Some(bound_tx),
            )
            .await;
        }
    }

    // Load configuration
    let mut config = match Config::load(&args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            std::process::exit(1);
        }
    };

    // A tunnel makes this server internet-facing, which changes what the
    // configuration is allowed to be. Resolved before logging starts so a
    // refusal (e.g. --no-auth) is reported plainly rather than as a log line.
    let provider = match config.tunnel_provider() {
        Ok(provider) => provider,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            std::process::exit(1);
        }
    };
    // The posture decides the security defaults. Attaching to a relay publishes
    // this machine just as a tunnel does, so it goes through the same hardening
    // rather than a parallel set of rules — and so does a non-loopback bind: a
    // LAN is other people's machines too, and host checking (the DNS rebinding
    // defence) is a different axis that does not fill this gap.
    let posture = config.posture(provider.is_some(), args.relay_url.is_some());
    let mut exposure = if posture == Posture::Exposed {
        match config.harden_for_public_exposure(&args) {
            Ok(exposure) => exposure,
            Err(e) => {
                eprintln!("Configuration error: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        PublicExposure::default()
    };
    // Authentication is not only switched on by exposure: `--require-auth`,
    // `--api-key`, a preset and a capability list each turn it on, and a
    // loopback bind never reaches the hardening above. Whichever way it was
    // asked for, the key has to exist *here* — before `to_server_config`
    // below, and while there is still a banner to print it on. Left to the
    // server (`serve_on`) the key was created after the banner, reported only
    // as an `INFO` line, and at `-l warn` a `--require-auth` server started,
    // enforced authentication, and told nobody the key: confirmed by running
    // it, not inferred. `ensure_api_key` returns `None` when the hardening
    // already issued one, so the exposed path is untouched.
    if exposure.generated_key.is_none() {
        exposure.generated_key = config.ensure_api_key();
    }

    if args.relay_url.is_some() && args.enroll_token.is_none() {
        eprintln!("Configuration error: --relay requires --enroll-token (or --enroll-token-file, or SHELL_TUNNEL_ENROLL_TOKEN)");
        std::process::exit(1);
    }
    if let Some(lines) = follow_refusal(&args, exposure.generated_key.is_some()) {
        for line in lines {
            eprintln!("{line}");
        }
        std::process::exit(1);
    }

    // Serving TLS is a relay-mode capability. Ignoring the flag here would start
    // a plaintext server for someone who asked for an encrypted one — the exact
    // silent failure every other path in this binary refuses to make.
    if args.tls_cert.is_some() {
        // Names what was actually passed. `--tls-self-signed` fills in
        // `tls_cert`/`tls_key` with defaults during parsing, so reporting the
        // field rather than the flag sent an operator looking for two flags
        // they never wrote.
        // Carries its own verb: one flag applies, two apply.
        let given = if args.tls_self_signed {
            "--tls-self-signed applies"
        } else {
            "--tls-cert/--tls-key apply"
        };
        eprintln!("Configuration error: {given} to `shell-tunnel relay`.");
        eprintln!("A gateway is reached through a tunnel or a relay, which carry their own TLS;");
        eprintln!("to expose one directly, put a reverse proxy in front — and pass --require-auth");
        eprintln!("with it. A proxy does not change the bind address, so a loopback-bound gateway");
        eprintln!("goes on treating itself as local, with authentication off, while the proxy");
        eprintln!("publishes it to whoever can reach the proxy.");
        std::process::exit(1);
    }
    #[cfg(not(feature = "relay-client"))]
    if args.relay_url.is_some() {
        eprintln!("Configuration error: this build has no relay client.");
        eprintln!("Rebuild with `--features relay-client`, or use --tunnel.");
        std::process::exit(1);
    }

    // Initialize logging with configured level
    start_logging(&args, config.log_filter());

    info!("shell-tunnel v{}", env!("CARGO_PKG_VERSION"));

    // Background update check (unless disabled; only with the `self-update` feature)
    #[cfg(feature = "self-update")]
    if !args.no_update_check {
        shell_tunnel::update::background_update_check();
    }

    // Convert to server config
    // Unchanged in outcome by the posture switch above: `allowed_hosts` already
    // declines to check the `Host` header on a non-loopback bind of its own
    // accord, so the one quadrant where the posture is broader than the old
    // `provider.is_some() || relay` test was returning `None` here anyway.
    let allowed_hosts = config.allowed_hosts(&args, posture == Posture::Exposed);
    let server_config = match config.to_server_config() {
        Ok(mut c) => {
            if let Some(hosts) = allowed_hosts {
                c.security = c.security.with_allowed_hosts(hosts);
            }
            c
        }
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            std::process::exit(1);
        }
    };

    // The bound address is logged once the listener exists, by `serve`. Saying
    // it here would be a guess: attaching to a relay lets the OS choose the
    // port, so this line used to announce 3000 while the server bound something
    // else entirely.

    // A root that exists but is a plain file canonicalises fine and then fails
    // every resolve afterward with a confusing 404 — caught here instead, at
    // startup, where an operator will actually see it.
    //
    // Built before the audit sink below (this used to run after it): the
    // sink's `OpenOptions::create(true)` would otherwise create `--audit-log`
    // on disk before the containment check that follows had any chance to
    // refuse it, leaving a stray empty file *inside* the fs jail — creating a
    // file nobody asked for on a path that is about to fail startup anyway.
    let fs_root = if let Some(fs_root) = args.fs_root.as_ref() {
        if !fs_root.is_dir() {
            eprintln!(
                "--fs-root {} cannot be used: not a directory",
                fs_root.display()
            );
            eprintln!("The directory must exist and be readable.");
            std::process::exit(2);
        }
        match shell_tunnel::FsRoot::new(fs_root) {
            Ok(root) => root,
            Err(e) => {
                eprintln!("--fs-root {} cannot be used: {e}", fs_root.display());
                eprintln!("The directory must exist and be readable.");
                std::process::exit(2);
            }
        }
    } else {
        // No flag means the whole machine, not "off". A token holding `exec`
        // already reads and writes anything this process can, so confining
        // the file API by default withholds nothing from `operator` or
        // `full-control` — it only forces callers onto the slow path for
        // every destination outside the jail. `file-read` and `file-write`
        // hold `fs.*` without `exec`, so that reasoning does not cover them:
        // for those two presets `--fs-root` is the only confinement there
        // is, and it has to be asked for explicitly (see docs/USAGE.md).
        shell_tunnel::FsRoot::machine_wide()
    };

    // Read before anything is served, and refused whole when any definition is
    // wrong: a server that started on a file it could not read would answer
    // "no such action" for every one, which reads as "not granted" rather
    // than "not loaded".
    let actions = match args.actions.as_ref() {
        Some(path) => match shell_tunnel::actions::ActionSet::load(path) {
            Ok(actions) => actions,
            Err(e) => {
                eprintln!("--actions {} cannot be used: {e}", path.display());
                std::process::exit(2);
            }
        },
        None => shell_tunnel::actions::ActionSet::default(),
    };
    let explicit_grants: Vec<String> = config
        .security
        .auth
        .capabilities
        .iter()
        .chain(
            config
                .security
                .auth
                .tokens
                .iter()
                .flat_map(|t| &t.capabilities),
        )
        .cloned()
        .collect();
    if let Err(message) = check_action_grants(&explicit_grants, &actions) {
        eprintln!("Configuration error: {message}");
        std::process::exit(2);
    }
    // Refused whole, like `--actions`: a server that started without one of
    // the services it was told to expose would answer `404` for it, which
    // reads as "not exposed" rather than "misconfigured".
    let exposes = match shell_tunnel::expose::ExposeSet::parse(&args.expose) {
        Ok(exposes) => exposes,
        Err(e) => {
            eprintln!("--expose cannot be used: {e}");
            std::process::exit(2);
        }
    };
    if let Err(message) = check_expose_grants(&explicit_grants, &exposes) {
        eprintln!("Configuration error: {message}");
        std::process::exit(2);
    }

    // Derived once, here. The containment check below and the sink creation
    // after it both read this value — the default path lives in the working
    // directory too, so it can land inside `--fs-root`, and it has to face the
    // same check when it does.
    let audit_log = effective_audit_log(args.audit_log.as_deref(), posture);

    // The audit log must not sit inside the fs jail: from that moment an
    // fs.write token could DELETE or overwrite-by-upload the trail recording
    // its own actions. `.shell-tunnel-uploads` has a reserved-path refusal
    // for exactly this shape of problem (`src/api/fs.rs`); the audit log had
    // nothing, because the audit layer predates the jail and neither knew
    // about the other's path.
    //
    // Checked here, before the audit sink is created below: `--audit-log`
    // does not exist yet in the common case (first startup), only its parent
    // directory does — see `audit_log_is_inside_fs_root`'s own doc comment
    // for why the check works on the parent rather than the whole path.
    // `fs_root`'s path is already canonicalised by `FsRoot::new` above.
    //
    // Only when `--fs-root` narrows the scope. Machine-wide there is nowhere
    // outside to point the log at, so this refusal has nothing to offer: the
    // trail is reachable by the file API wherever it sits. (This used to add
    // "as it already is by `exec`, which every preset carrying `fs.*` also
    // carries" — no longer true of `file-read`/`file-write`, which hold `fs.*`
    // without `exec`. The conclusion is unaffected: machine-wide means nothing
    // is outside, whatever the token holds.) The banner says so rather than
    // pretending otherwise.
    if let (Some(path), Some(jail)) = (audit_log.as_ref(), fs_root.jail_path()) {
        match audit_log_is_inside_fs_root(path, jail) {
            // Two refusals, because there are two different mistakes to
            // correct. Telling someone their chosen path is wrong when they
            // never chose one sends them looking for a flag they did not pass.
            Ok(true) => {
                if args.audit_log.is_some() {
                    eprintln!(
                        "--audit-log {} cannot be used: it resolves inside --fs-root {}",
                        path.display(),
                        jail.display()
                    );
                    eprintln!("An fs.write token could delete or overwrite the trail recording its own actions. Point --audit-log outside the fs root.");
                } else {
                    eprintln!(
                        "A publicly reachable server writes an audit trail, and its default location ({}) resolves inside --fs-root {}",
                        DEFAULT_AUDIT_LOG,
                        jail.display()
                    );
                    eprintln!("An fs.write token could delete or overwrite the trail recording its own actions. Pass --audit-log with a path outside the fs root.");
                }
                std::process::exit(2);
            }
            Ok(false) => {}
            // Not treated as "not inside, proceed": an inability to verify
            // containment is not evidence of its absence. Refusing here is
            // the same fail-closed choice `refuse_if_reserved` makes in
            // `src/api/fs.rs` when it cannot compute a path's canonical
            // form — an approximate "probably fine" would read as a
            // guarantee this check does not have grounds to make.
            Err(e) => {
                eprintln!(
                    "--audit-log {} cannot be checked against --fs-root {}: {e}",
                    path.display(),
                    jail.display()
                );
                std::process::exit(2);
            }
        }
    }

    // Checked and opened before the audit sink is created, for the reason the
    // containment check above runs first: a start that is about to be refused
    // creates nothing.
    let checkpoints = match open_checkpoints(&args, fs_root.jail_path(), audit_log.as_deref()) {
        Ok(checkpoints) => checkpoints,
        Err(message) => {
            eprintln!("Configuration error: {message}");
            std::process::exit(2);
        }
    };

    // Opened only now, after the checks above have had their chance to refuse —
    // so a path that cannot be written still stops startup here rather than
    // leaving an operator believing there is a trail, and a path inside the
    // fs jail never gets this far at all.
    let audit = match &audit_log {
        Some(path) => {
            match shell_tunnel::audit::AuditSink::file_with_limit(path, args.audit_rotation_limit())
            {
                Ok(sink) => std::sync::Arc::new(sink),
                // Two failures again, for the same reason the containment check
                // above splits: an exposed server in an unwritable working
                // directory never named this path, and a bare `Configuration
                // error:` sends such an operator looking for the flag they did
                // not pass — with no hint that an audit trail exists at all.
                // Reachable without doing anything unusual: a service unit with
                // a read-only working directory, a network share, an install
                // location the account cannot write.
                Err(e) => {
                    if args.audit_log.is_some() {
                        eprintln!("--audit-log {} cannot be used: {e}", path.display());
                        eprintln!("The parent directory must exist and be writable.");
                    } else {
                        eprintln!("A publicly reachable server writes an audit trail, and its default location ({}) cannot be created: {e}", DEFAULT_AUDIT_LOG);
                        eprintln!("Start the server in a writable directory, or pass --audit-log with a path elsewhere.");
                    }
                    std::process::exit(1);
                }
            }
        }
        None => std::sync::Arc::new(shell_tunnel::audit::AuditSink::Disabled),
    };
    // The posture banner names the trail on stdout, so logging it here as well
    // printed the same path twice, two lines apart, on every exposed run. The
    // log line cannot simply be deleted: a local server gets no banner at all
    // (nothing was narrowed, so `posture_banner` reports nothing) and can still
    // be handed `--audit-log` explicitly, and this is the only place that says
    // so. So it stays exactly where the banner is silent.
    if audit.is_enabled() && posture == Posture::Local {
        info!("audit trail: {}", audit_log.as_ref().unwrap().display());
    }
    // The banner is the whole mitigation for a file API that no longer needs a
    // flag to exist: an operator who never passes `--fs-root` still has to be
    // told, in one unmissable line, what the API can reach. Printed before the
    // server starts so it is not buried under request logging.
    // Read after `harden_for_public_exposure` (far above), so the promoted
    // `operator` is what gets described rather than the pre-promotion state.
    // An `Err` is unreachable here: `to_server_config` resolved these same two
    // fields earlier and exited on an unknown preset. Should that ever change,
    // falling back to `None` reports the wildcard — the direction that
    // overstates the grant rather than understating it.
    //
    // Resolved once and shared with the file-scope test below. Two call sites
    // resolving the same thing separately is exactly the drift both lines exist
    // to avoid: they must describe one token, not two independent guesses at it.
    let resolved = config.resolved_capabilities().ok().flatten();
    let scope = token_scope(config.security.auth.preset.as_deref(), resolved.as_ref());
    // `to_server_config` already refused a token without a scope, so this
    // cannot fail here; an empty list is the conservative fallback.
    let named_tokens = config.named_tokens().unwrap_or_default();
    let named_scopes: Vec<(String, TokenScope)> = named_tokens
        .iter()
        .map(|t| {
            (
                t.label.clone(),
                token_scope(t.preset.as_deref(), Some(&t.capabilities)),
            )
        })
        .collect();
    for line in posture_banner(
        posture,
        &scope,
        !config.security.auth.api_keys.is_empty(),
        &named_scopes,
        audit_log.as_deref(),
        !args.allow_hosts.is_empty(),
    ) {
        outln!("{line}");
    }
    // The generated key belongs with the reachability it unlocks, not after the
    // file-API block. Only the bare-bind path prints it here: a tunnel prints
    // its own banner once the URL exists (`print_banner`), and a relay prints
    // one beside its attach output (`run_with_relay`), so printing here too
    // would report the same key twice.
    //
    // A loopback bind reaches this line too, and now has something to print:
    // the block above is empty for `Posture::Local` (nothing was narrowed, so
    // there is nothing to report), but a key issued for `--require-auth` is
    // not reachability information — it is the one value the operator cannot
    // start without, whoever can reach the port. stdout, unconditionally, is
    // the only place that survives `-l warn`.
    if provider.is_none() && args.relay_url.is_none() {
        if let Some(key) = &exposure.generated_key {
            outln!("{}", generated_api_key_lines(key));
        }
    }
    // Resolved before the banner so the banner can report it, and so an
    // out-of-range value exits without first printing a banner for a server
    // that is about to die. It was decided after the banner until the banner
    // needed to name it.
    let chunk_size = resolve_chunk_size(&args);
    let relayed_chunk_size = resolve_relayed_chunk_size(&args, chunk_size);

    // Above the file-API block rather than below it, so that the block's last
    // line is still the last line of the banner. An absence assertion has to
    // read past where the missing line would have been, and a test that stops
    // at the previous line cannot tell "not printed" from "not printed yet".
    for line in orphan_banner(args.kill_orphans) {
        outln!("{line}");
    }
    for line in follow_banner(args.follow_relay_updates, cfg!(windows) && !is_service()) {
        outln!("{line}");
    }
    outln!("File API:    {}", fs_root.describe());
    if let Some(path) = args.actions.as_ref() {
        outln!(
            "Actions:     {} defined in {}",
            actions.len(),
            path.display()
        );
    }
    for line in expose_banner(&exposes, config.security.auth.enabled, resolved.as_ref()) {
        outln!("{line}");
    }
    if let Some(checkpoints) = &checkpoints {
        for line in checkpoint_banner(&checkpoints.report(), fs_root.jail_path().is_none()) {
            outln!("{line}");
        }
    }
    // Only when there is something to explain. A relay-forwarded request is
    // now held to a different chunk size than a direct one (Phase 3: a direct
    // caller reaches this device without the relay's fixed request deadline
    // in the way, including over a direct-connect socket on a relay-joined
    // device), so "the plain default" is no longer one number to compare
    // against — cycle-64 made the single-number version of this substitution
    // *silently*, and an operator comparing two deployments found no line
    // explaining why one hands out 262144 and the other 4194304. Printing it
    // unconditionally would put a constant on every run instead; the
    // deviation is the signal, which is the same rule the generated-key line
    // already follows.
    if relayed_chunk_size != chunk_size {
        outln!(
            "             upload chunk size: {chunk_size} bytes direct, {relayed_chunk_size} bytes via relay"
        );
        if args.fs_chunk_size.is_none() {
            outln!("             (a relayed chunk must finish inside the relay's request deadline; pass --fs-chunk-size to raise both)");
        }
    } else if chunk_size != shell_tunnel::fs::DEFAULT_CHUNK_SIZE {
        outln!("             upload chunk size: {chunk_size} bytes");
    }
    // The one combination the lines above describe truthfully and still leave
    // an operator to assemble for themselves. For `operator` or `full-control`
    // a machine-wide file API withholds nothing that `exec` did not already
    // grant, so there is nothing to say; for a token holding `fs.*` without
    // `exec` the file API *is* the whole grant, and `--fs-root` is the only
    // thing that would have narrowed it. A preset name that sounds narrow
    // ("file-read") is precisely how this is reached by accident.
    if fs_root.jail_path().is_none()
        && !config.security.auth.api_keys.is_empty()
        && file_scope_is_the_whole_grant(config.security.auth.enabled, resolved.as_ref())
    {
        outln!("             this token holds the file API without `exec`, so --fs-root is the only confinement it has — and it was not given");
    }
    for token in &named_tokens {
        if fs_root.jail_path().is_none()
            && file_scope_is_the_whole_grant(
                config.security.auth.enabled,
                Some(&token.capabilities),
            )
        {
            outln!(
                "             token '{}' holds the file API without `exec`, so --fs-root is the only confinement it has — and it was not given",
                token.label
            );
        }
    }
    if fs_root.jail_path().is_none() && audit_log.is_some() {
        // The `exec` clause this line used to carry ("as it already is for
        // `exec`") assumed every token reaching the file API also holds `exec`.
        // `file-read` and `file-write` hold `fs.*` without it, so the clause was
        // false for exactly the scopes drawn around that boundary — and this
        // line now prints on every exposed run, not only when `--audit-log` was
        // passed. What remains names no capability at all: the subject is the
        // file API's reach, which is what this line actually knows. Naming one
        // — even conditionally, as "a token holding `fs.write` could overwrite
        // it" — puts the same token-shaped assumption back in a different
        // grammatical costume, and under `--preset file-read` no token this
        // server issues holds `fs.write` to begin with.
        outln!("             the audit log is within this scope — nothing is outside a machine-wide file API");
    }

    let state = shell_tunnel::AppState::new()
        .with_audit(audit)
        .with_kill_orphans(args.kill_orphans)
        .with_fs_root(fs_root)
        .with_actions(actions)
        .with_exposes(exposes);

    let state = state.with_chunk_size(chunk_size, relayed_chunk_size);
    let state = match checkpoints {
        Some(checkpoints) => state.with_checkpoints(checkpoints),
        None => state,
    };

    // A background process does not outlive the server that started it. Held
    // to the end of this function, so returning, failing, or being dropped by
    // a service stop request all end them.
    let _processes = state.processes.shutdown_on_drop();

    // Sessions never survive a restart, so any `.part` staging file still
    // present is unreachable — nothing can resume it and nothing will
    // complete it. Swept once, here, before the server starts accepting.
    // `sweep_orphaned_uploads` (not the lower-level `fs::sweep_orphan_parts`)
    // so each orphan leaves an `upload.orphaned` audit event rather than
    // vanishing with only a count logged.
    if let Some(root) = state.fs.as_ref() {
        let removed = shell_tunnel::api::fs::sweep_orphaned_uploads(root, &state.audit);
        if removed > 0 {
            info!("removed {removed} orphaned upload staging file(s)");
        }
    }

    // Reclaiming what a client abandoned. Nothing else does it on a quiet
    // server: `create_upload_blocking`'s opportunistic sweep (`src/api/fs.rs`)
    // only runs when a *new* upload is requested, and a shell session had no
    // opportunistic path at all — `SessionStore::sweep_idle` had no caller
    // outside tests, so a client that created sessions and never `DELETE`d
    // them accumulated them for as long as the process ran.
    //
    // One task for both, because both answer the same question on the same
    // clock, and two tickers would be two places to keep in step. Shell
    // sessions are swept unconditionally; uploads only when a filesystem root
    // makes them reachable at all.
    {
        let store = state.store.clone();
        let uploads = state.uploads.clone();
        let audit = state.audit.clone();
        let sweep_uploads = state.fs.is_some();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(300));
            loop {
                ticker.tick().await;
                // `UploadStore::sweep` (removes staging files) and
                // `AuditSink::record` (opens/writes/flushes the audit log) are
                // both blocking I/O, so — unlike the brief this task started
                // from, which called them straight from the spawned async task
                // — the calls are wrapped in `spawn_blocking` here. Same
                // convention as every filesystem route in `src/api/fs.rs`: a
                // slow disk must never stall the worker pool that also runs
                // `/health` and the accept loop.
                let store = store.clone();
                let uploads = uploads.clone();
                let audit = audit.clone();
                let (sessions_dropped, uploads_dropped) = tokio::task::spawn_blocking(move || {
                    let sessions = shell_tunnel::api::sweep::sweep_expired_sessions(
                        &store,
                        &audit,
                        shell_tunnel::session::IDLE_TTL,
                    );
                    let uploads = if sweep_uploads {
                        shell_tunnel::api::fs::sweep_expired_uploads(
                            &uploads,
                            &audit,
                            shell_tunnel::fs::SESSION_TTL,
                        )
                    } else {
                        0
                    };
                    (sessions, uploads)
                })
                .await
                .unwrap_or((0, 0));
                if sessions_dropped > 0 {
                    info!("swept {sessions_dropped} idle shell session(s)");
                }
                if uploads_dropped > 0 {
                    info!("swept {uploads_dropped} expired upload session(s)");
                }
            }
        });
    }

    #[cfg(feature = "relay-client")]
    if let Some(relay_url) = args.relay_url.clone() {
        return run_with_relay(server_config, &args, relay_url, exposure, state).await;
    }

    let Some(provider) = provider else {
        // A non-loopback bind reaches here with neither tunnel nor relay to
        // print for it, and it is now hardened like both — so its warnings are
        // reported here as well. The generated key is not: it is printed with
        // the posture banner above, beside the reachability it unlocks.
        // Locally `PublicExposure::default()` is empty and both stay silent, so
        // the zero-friction local path is untouched.
        for warning in &exposure.warnings {
            warn!("{}", warning);
        }
        let listener = bind_or_exit(&server_config).await;
        return shell_tunnel::api::serve_on(listener, server_config, state).await;
    };

    let local: SocketAddr = server_config
        .bind_address()
        .parse()
        .expect("bind address is built from a parsed IpAddr and a u16 port");
    let listener = bind_or_exit(&server_config).await;
    let server = tokio::spawn(shell_tunnel::api::serve_on(listener, server_config, state));

    // Open the tunnel only once the port actually accepts, so the provider is
    // not racing the listener and reporting connection failures.
    wait_until_listening(local, Duration::from_secs(5)).await;

    let mut tunnel = match tokio::task::spawn_blocking(move || {
        tunnel::start(provider.as_ref(), local, tunnel::URL_TIMEOUT)
    })
    .await
    .expect("tunnel supervisor task panicked")
    {
        Ok(handle) => handle,
        Err(e) => {
            // The caller asked to be reachable. Serving local-only while
            // reporting success would be the worst possible outcome.
            // `ShellTunnelError::Tunnel` already renders as "tunnel error: …";
            // prefixing it again would stutter.
            eprintln!("{}", e);
            server.abort();
            std::process::exit(1);
        }
    };

    for warning in &exposure.warnings {
        warn!("{}", warning);
    }
    print_banner(&tunnel, exposure.generated_key.as_deref());

    // Supervise: if the tunnel client dies, the advertised URL is dead with it
    // (a restart would allocate a different one), so the server goes down too
    // rather than staying up at an address nobody can reach.
    tokio::select! {
        result = server => result.expect("server task panicked"),
        () = tunnel_died(&mut tunnel) => {
            eprintln!("Tunnel closed: the public URL is no longer reachable. Shutting down.");
            std::process::exit(1);
        }
    }
}

/// Take the gateway's listening socket, or report why not and exit.
///
/// The `?` this replaces ended a failed startup with the `Debug` form of an
/// `io::Error` — `Error: Io(Os { code: 10048, kind: AddrInUse, ... })`. Every
/// other refusal in this binary is written for an operator; a taken port, which
/// is the most common one, was the exception.
async fn bind_or_exit(config: &shell_tunnel::ServerConfig) -> tokio::net::TcpListener {
    match shell_tunnel::api::bind(config).await {
        Ok(listener) => listener,
        Err(shell_tunnel::ShellTunnelError::Io(e)) => {
            eprintln!(
                "{}",
                shell_tunnel::error::explain_bind_failure("server", &config.bind_address(), &e)
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// Run the relay server.
///
/// The enrollment token is generated when unset, mirroring the gateway's API
/// key: an operator can start a working relay with one command, and the secret
/// they need is printed rather than assumed.
async fn run_relay(args: &Args) -> shell_tunnel::Result<()> {
    let bind = SocketAddr::new(args.host, args.port);

    let (enroll_token, generated) = match &args.enroll_token {
        Some(token) => (token.clone(), false),
        None => (shell_tunnel::security::generate_api_key(), true),
    };

    let mut config = RelayConfig::new(bind, &enroll_token);
    if let Some(base) = &args.public_base {
        config = config.with_public_base(base);
    }
    config = config.with_trusted_proxies(args.trusted_proxies.clone());
    if args.no_rate_limit {
        config = config.without_rate_limit();
    }
    #[cfg(feature = "tls")]
    let mut generated_cert = false;
    #[cfg(feature = "tls")]
    let mut cert_names: Vec<String> = Vec::new();
    #[cfg(feature = "tls")]
    let mut cert_missing: Vec<String> = Vec::new();
    #[cfg(feature = "tls")]
    let mut cert_fingerprint: Option<String> = None;
    #[cfg(feature = "tls")]
    if let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) {
        let files = shell_tunnel::tls::TlsFiles::new(cert, key);

        if args.tls_self_signed {
            let names = shell_tunnel::tls::certificate_names(args.public_base.as_deref(), bind);
            match files.ensure_self_signed(&names) {
                Ok(created) => {
                    generated_cert = created;
                    // Read back rather than remembering what was written: on a
                    // reused certificate there is nothing in memory to remember.
                    // That applies to the names as much as to the fingerprint —
                    // remembering the requested ones is what let a reused
                    // certificate be announced under a name it does not carry.
                    // A certificate that cannot be read leaves both lists
                    // empty, and the banner then says nothing about coverage
                    // rather than guessing at it.
                    if let Ok(covered) = files.covered_names(&names) {
                        cert_missing = names
                            .iter()
                            .filter(|name| !covered.contains(name))
                            .cloned()
                            .collect();
                        cert_names = covered;
                    }
                    cert_fingerprint = files.fingerprint().ok();
                }
                Err(e) => {
                    eprintln!("Configuration error: {}", e);
                    std::process::exit(1);
                }
            }
        }

        config = config.with_tls(files);
    }
    #[cfg(not(feature = "tls"))]
    if args.tls_cert.is_some() {
        eprintln!("Configuration error: this build cannot serve TLS.");
        eprintln!("Rebuild with `--features tls`, or put a reverse proxy in front.");
        std::process::exit(1);
    }
    start_logging(args, args.log_level.as_deref().unwrap_or("info"));

    // The gateway path says this through `PublicExposure`, whose comment gives
    // the reason: a defence the consumer explicitly turned off is not something
    // a default may decide for them. `run_relay` never touches that path, so
    // the flag took effect in complete silence — while the *device*, the less
    // exposed of the two, warned. Measured on 0.21.0: 200 wrong tokens, 200
    // `401`s, no `429` at any point, and nothing said at startup.
    //
    // What it turns off is named rather than left as "rate limiting": a relay's
    // limiter is not throughput management. Enrolment attempts land on a relay
    // route, so without it a weak token can be guessed as fast as the link
    // allows.
    //
    // It sits *below* `logging::init` because there is no subscriber above it —
    // written beside the flag it reads, this line compiled, ran, and printed
    // nothing at all. Found by running the binary, not by reading it.
    if args.no_rate_limit {
        warn!("rate limiting is disabled: the enrol token can be guessed at line speed");
    }

    // `0.0.0.0` is a bind address, not somewhere a device can dial. Printing it
    // as a join URL would hand the operator a command that cannot work off-box,
    // so a wildcard bind reports what it is listening on and leaves the address
    // to them. (Devices themselves are told the address their own connection
    // observed, which is what works behind TLS termination.)
    let scheme = if args.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    let reachable = if args.public_base.is_some() {
        Some(config.public_base_or(None))
    } else if !bind.ip().is_unspecified() {
        Some(format!("{scheme}://{bind}"))
    } else {
        None
    };

    // Bound before anything is announced. The banner below says where the relay
    // can be reached and hands out a join command; printing that and *then*
    // discovering the port is taken made both lines false, and sent the operator
    // to a device that could only report a timeout with no hint the relay was
    // the cause. `serve_relay_on` takes the listener from here.
    let listener = match shell_tunnel::relay::bind_relay(&config).await {
        Ok(listener) => listener,
        Err(shell_tunnel::ShellTunnelError::Io(e)) => {
            eprintln!(
                "{}",
                shell_tunnel::error::explain_bind_failure("relay", &bind.to_string(), &e)
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    // Also before anything is announced, and for the same reason. A page that
    // was asked for and cannot be served stops the start: running on without it
    // would look like a relay whose page is broken.
    let panel = match args.panel {
        None => None,
        Some(port) => match shell_tunnel::relay::bind_panel(port).await {
            Ok(panel) => Some(panel),
            Err(e) => {
                let address = format!("127.0.0.1:{port}");
                eprintln!(
                    "{}",
                    shell_tunnel::error::explain_bind_failure("status page", &address, &e)
                );
                std::process::exit(1);
            }
        },
    };

    match &reachable {
        Some(url) => outln!("\nRelay:        {url}"),
        None => outln!("\nRelay:        listening on {bind}"),
    }
    if let Some(address) = panel.as_ref().and_then(|p| p.local_addr().ok()) {
        outln!("Status page:  http://{address}/   (this machine only)");
    }
    if generated {
        outln!("Enroll token: {enroll_token}   (generated)");
        outln!("{}", generated_enroll_token_note());
    }
    let join_url = reachable.unwrap_or_else(|| format!("{scheme}://<this-host>:{}", bind.port()));

    // A self-signed certificate is trusted by nobody until its file reaches the
    // devices. The join line therefore carries `--relay-ca` rather than handing
    // out a command that fails on the first dial.
    // A self-signed certificate is trusted by nobody until the device is told
    // what to expect. The fingerprint is what goes in the join line: it travels
    // as one string in the text being copied anyway, and it does not care
    // whether the certificate names the address being dialled.
    #[cfg(feature = "tls")]
    let ca_flag = match &cert_fingerprint {
        Some(fp) => format!(" --relay-fingerprint {fp}"),
        None => String::new(),
    };
    #[cfg(not(feature = "tls"))]
    let ca_flag = String::new();

    // A token this process generated is already three lines above in plain
    // text, so a placeholder here withholds nothing — it only costs the line
    // the one thing it exists for, being copied whole. Every other value on it
    // is interpolated, so an operator ends up splicing a single field by hand
    // into an otherwise complete command.
    //
    // A token the operator supplied stays a placeholder, for the reason
    // `print_banner` keeps `(the key you configured)` rather than echoing a
    // configured API key: they have it already, and printing a secret they
    // handed in buys nothing that could not be lost.
    let token_arg = if generated {
        enroll_token.to_string()
    } else {
        "<token>".to_string()
    };
    outln!(
        "Devices join with:\n    shell-tunnel --relay {join_url} --enroll-token {token_arg}{ca_flag}\n"
    );

    // A port-less --public-base now inherits this relay's listen port (see
    // RelayConfig::resolved_public_base), so the URLs above already name a port
    // that something is serving — no restart needed for the common direct-expose
    // case. The one setup that wanted the port-less form is a proxy forwarding
    // the scheme default here; that operator names the port explicitly, so tell
    // them what was assumed rather than leaving it silent.
    if let Some(corrected) = config
        .public_base
        .as_deref()
        .and_then(|base| shell_tunnel::relay::public_base_port_hint(base, bind.port()))
    {
        let implied = if corrected.starts_with("https") {
            443
        } else {
            80
        };
        errln!(
            "Note: --public-base named no port, so the URLs above use this relay's port {}.",
            bind.port()
        );
        errln!(
            "      Fronted by a proxy on port {implied}? Re-run with that port in --public-base."
        );
        errln!();
    }

    // Which names the certificate covers, because a certificate that does not
    // name the address devices dial is the failure that shows up last.
    #[cfg(feature = "tls")]
    if args.tls_self_signed {
        let lines = certificate_banner(
            generated_cert,
            &cert_names,
            &cert_missing,
            args.tls_cert.as_deref(),
            args.tls_key.as_deref(),
            cert_fingerprint.is_some(),
        );
        if !lines.is_empty() {
            for line in lines {
                outln!("{line}");
            }
            outln!();
        }
    }

    serve_relay_with_panel(listener, panel, config).await
}

/// Serve locally while attached to a self-hosted relay.
///
/// Unlike a spawned tunnel, a dropped relay connection is recoverable: the relay
/// keeps addressing this device by the same id, so the client reconnects with
/// backoff instead of taking the server down with it.
#[cfg(feature = "relay-client")]
async fn run_with_relay(
    server_config: shell_tunnel::ServerConfig,
    args: &Args,
    relay_url: String,
    exposure: PublicExposure,
    state: shell_tunnel::AppState,
) -> shell_tunnel::Result<()> {
    use shell_tunnel::relay::client::{run as run_relay_client, RelayClientConfig};

    // Behind a relay the local listener only ever talks to this process, so the
    // port is an implementation detail — let the OS pick a free one unless the
    // user asked for a specific port. That removes the most common way this
    // setup fails: something else already holding 3000.
    let mut server_config = server_config;
    if !args.port_explicit {
        server_config.port = 0;
    }

    // One secret, born here, shared by the two halves of the loopback hop:
    // the server's limiter recognises it and does not count the request, and
    // the relay client sends it with every request it replays. See
    // `RateLimitConfig::trusted_hop_token` for why the hop is exempt.
    let hop_token = shell_tunnel::security::generate_api_key();
    server_config.security.rate_limit.trusted_hop_token = Some(hop_token.clone());

    // A binary swapped in by an update counts its start before anything is
    // served — a start that dies before attaching is the one this protects
    // against, and it must be counted before it can die.
    #[cfg(feature = "self-update")]
    let follow = if args.follow_relay_updates {
        let exe = std::env::current_exe().map_err(shell_tunnel::ShellTunnelError::Io)?;
        let pending = shell_tunnel::update::follow::on_start(&exe, &state.audit).await?;
        Some((exe, pending, state.clone()))
    } else {
        None
    };

    let listener = shell_tunnel::api::bind(&server_config).await?;
    let local = listener
        .local_addr()
        .map_err(shell_tunnel::ShellTunnelError::Io)?;
    // Kept for the attach events below, which `GET /api/v1` reports from.
    let attached = state.clone();
    let server = tokio::spawn(shell_tunnel::api::serve_on(listener, server_config, state));

    let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
    let client_config = RelayClientConfig {
        relay_url,
        enroll_token: args
            .enroll_token
            .clone()
            .expect("checked before logging starts"),
        local,
        label: None,
        // Naming the device after the machine keeps its URL stable across
        // restarts without the operator naming every host by hand.
        device_name: args
            .device_name
            .clone()
            .or_else(shell_tunnel::relay::client::default_device_name),
        fingerprint: args.relay_fingerprint.clone(),
        ca_file: args.relay_ca.clone(),
        events: Some(events_tx),
        // A real device answers another device's direct-connect request —
        // see the field's own doc comment on `RelayClientConfig`. This path
        // never initiates one itself, so it has no use for `direct_events`.
        serve_direct_requests: true,
        direct_events: None,
        local_hop_token: Some(hop_token),
        activity: Some(std::sync::Arc::clone(&attached.activity)),
    };

    for warning in &exposure.warnings {
        warn!("{}", warning);
    }
    if let Some(key) = &exposure.generated_key {
        outln!("{}", generated_api_key_lines(key));
    }

    // The first enrolment is the one worth a banner; the ones after it are
    // recoveries from a drop, and the URL they report is the same URL. Saying
    // so on stdout each time would push the block an operator is still reading
    // off the top of the screen, so a reconnect is a log line — which is also
    // the stream the drop it recovers from was reported on.
    let generated_key = exposure.generated_key.clone();
    // The follower sees every attach outcome too; the banner task hands each
    // one on before looking at it.
    let (follow_tx, follow_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut announced = false;
        while let Some(event) = events_rx.recv().await {
            let _ = follow_tx.send(event.clone());
            // Only an enrolment has a line to print; a refusal ends the client
            // and is reported by the error it returns.
            let shell_tunnel::relay::client::AttachEvent::Enrolled {
                public_url: url,
                relay_version,
            } = event
            else {
                continue;
            };
            attached.record_relay_enrolment(relay_version);
            if announced {
                info!("re-attached to relay as {url}");
            } else {
                print_relay_banner(&url, generated_key.as_deref());
                announced = true;
            }
        }
    });

    #[cfg(feature = "self-update")]
    let follower = async move {
        use shell_tunnel::update::follow;
        let Some((exe, pending, state)) = follow else {
            drop(follow_rx);
            return std::future::pending().await;
        };
        let mut events = follow_rx;
        let cfg = follow::FollowConfig::default();
        let first = match pending {
            Some(pending) => {
                follow::probation(&exe, pending, &mut events, &cfg, &state.audit).await?
            }
            None => None,
        };
        Err(follow::follow(state, exe, events, cfg, first).await)
    };
    #[cfg(not(feature = "self-update"))]
    let follower = async move {
        drop(follow_rx);
        std::future::pending::<shell_tunnel::Result<()>>().await
    };

    tokio::select! {
        result = server => result.expect("server task panicked"),
        // The client only returns once attaching is pointless — another
        // process has taken this device's name. `exit_for` says so and picks
        // the exit status a service manager can tell apart.
        result = run_relay_client(client_config, None) => result,
        // Returns only to end the process for an update (or a rollback).
        result = follower => result,
    }
}

/// Poll until `addr` accepts a connection, or `timeout` elapses.
///
/// A timeout is not fatal: the tunnel client will retry on its own, and failing
/// to start the tunnel over a slow bind would be the worse error.
async fn wait_until_listening(addr: SocketAddr, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Resolve once the tunnel client is no longer running.
async fn tunnel_died(tunnel: &mut TunnelHandle) {
    while tunnel.is_alive() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Print the ready-to-use banner: where the server is, and how to call it.
///
/// The API key is echoed only when shell-tunnel generated it — that is the
/// user's only copy. A key the user supplied is referenced by name instead, so
/// running under a tunnel never writes their secret to stdout.
fn print_banner(tunnel: &TunnelHandle, generated_key: Option<&str>) {
    let url = tunnel.public_url();
    let key_line = match generated_key {
        Some(key) => generated_api_key_lines(key),
        None => "API key:     (the key you configured)".to_string(),
    };
    let key_value = generated_key.unwrap_or("$SHELL_TUNNEL_API_KEY");

    outln!(
        "\nPublic URL:  {url}   (via {provider})\n{key_line}\n{}\n",
        try_curl_block(url, key_value),
        provider = tunnel.provider(),
    );
}

/// The `Try:` block — one command that exercises the URL just announced.
///
/// Written as a single literal rather than continued across source lines with
/// `\`: `cargo fmt` folds such a continuation into a run of spaces, which has
/// shipped broken user-facing text here four times.
fn try_curl_block(url: &str, key_value: &str) -> String {
    format!("Try:         curl -X POST {url}/api/v1/execute \\\n               -H \"Authorization: Bearer {key_value}\" \\\n               -H \"Content-Type: application/json\" \\\n               -d '{{\"command\":\"echo hi\"}}'")
}

/// The banner for a device that has just attached to a relay.
///
/// Announced here rather than by the relay client, which used to `println!` the
/// URL from inside the library — a consumer embedding that client got writes to
/// stdout it never asked for, and one line of this binary's banner lived where
/// no banner test looks.
///
/// It carries no `API key:` line, and that asymmetry with the tunnel's banner
/// is deliberate. A tunnel's URL exists before anything is served, so its
/// banner can announce both at once. A device's URL is not known until the
/// relay accepts it, and a relay that never accepts it leaves the client
/// retrying in backoff forever — so the key is printed before any of that, and
/// repeating it here as a labelled line would report the same value twice.
/// It still appears in the command below, which is what makes that command
/// runnable as printed.
#[cfg(feature = "relay-client")]
fn print_relay_banner(url: &str, generated_key: Option<&str>) {
    let key_value = generated_key.unwrap_or("$SHELL_TUNNEL_API_KEY");
    outln!(
        "\nPublic URL:  {url}   (via relay)\n{}\n",
        try_curl_block(url, key_value)
    );
}

/// The file name an audit trail lands on by default once the server is exposed.
///
/// Created in the working directory and reused across restarts — the same
/// structure as the self-signed certificate (`shell-tunnel-cert.pem`).
const DEFAULT_AUDIT_LOG: &str = "shell-tunnel-audit.jsonl";

/// The audit log path actually used.
///
/// An explicitly named path wins. Absent one, an exposed server gets the
/// default path; a local one gets nothing — locally we still create no file
/// nobody asked for.
fn effective_audit_log(explicit: Option<&Path>, posture: Posture) -> Option<PathBuf> {
    match (explicit, posture) {
        (Some(path), _) => Some(path.to_path_buf()),
        (None, Posture::Exposed) => Some(PathBuf::from(DEFAULT_AUDIT_LOG)),
        (None, Posture::Local) => None,
    }
}

/// What a token issued by this server actually holds.
///
/// The banner used to assume the answer was always `operator`, which is only
/// true when nothing was chosen and the default promoted it. Naming the three
/// cases makes the wildcard impossible to describe as a scope by accident.
#[derive(Debug, PartialEq, Eq)]
enum TokenScope {
    /// Every capability, including any added in later versions.
    Wildcard,
    /// A named preset, holding exactly what that name grants.
    ///
    /// The capabilities travel with the name because the name alone cannot say
    /// whether anything was narrowed — `operator` held every capability until
    /// 0.32.0 and withholds only `expose:*` since, and a banner that printed
    /// the name alone presented the first as a boundary and hid the second.
    Preset { name: String, listed: Vec<String> },
    /// An explicit set of capability strings, in a stable order.
    Explicit(Vec<String>),
}

/// Describe the scope in force from the *resolved* facts.
///
/// `capabilities` is the set that actually reaches the server, so it — not the
/// preset name — decides whether anything is scoped at all. `None` means
/// nothing narrowed it: the full-control default, which is the wildcard.
///
/// The preset name is used only when it still describes the whole set. A preset
/// with capabilities unioned on top grants more than its name promises, and
/// naming it there would understate the token.
fn token_scope(preset: Option<&str>, capabilities: Option<&CapabilitySet>) -> TokenScope {
    let Some(set) = capabilities else {
        return TokenScope::Wildcard;
    };
    if set.is_wildcard() {
        return TokenScope::Wildcard;
    }
    // Sorted because the set is a `HashSet`: unsorted, the same configuration
    // would print a different banner on every run.
    let mut listed: Vec<String> = set.iter().cloned().collect();
    listed.sort();

    match preset {
        Some(name) if shell_tunnel::security::preset(name).as_ref() == Some(set) => {
            TokenScope::Preset {
                name: name.to_string(),
                listed,
            }
        }
        _ => TokenScope::Explicit(listed),
    }
}

/// The `Reachable:` line for a non-wildcard scope, plus the qualifier a scope
/// that withholds nothing needs.
///
/// `prefix` names the preset where there is one. The second line exists only
/// for the case that would otherwise mislead: it says outright that the grant
/// covers everything this version defines, so nobody reads a preset name as a
/// boundary. Indented to the column the values start at, matching the other
/// qualifier lines in this banner.
fn scope_lines(prefix: &str, listed: &[String]) -> Vec<String> {
    let quoted: Vec<String> = listed.iter().map(|c| format!("`{c}`")).collect();
    let mut lines = vec![format!(
        "Reachable:   from other machines — tokens are scoped to {prefix}{}",
        quoted.join(", ")
    )];
    if !narrows_something(listed) {
        lines.push(
            "             that is every capability this version defines, so nothing is withheld today; the wildcard differs only for capabilities added later".to_string(),
        );
    } else if let Some(withheld) = withheld_beside_exec(listed) {
        lines.push(format!(
            "             every capability this version defines except {withheld}"
        ));
    }
    lines
}

/// What a scope holding `exec` still withholds, quoted, if anything.
///
/// A scope with `exec` reaches every command and file, so the few things it
/// does not hold are the whole of its boundary — and `operator` has one since
/// 0.32.0 (`expose:*`). Listing the grant alone would leave a reader to find
/// the missing item by comparing lists. A scope without `exec` is a real
/// boundary, and its list already says what it is.
fn withheld_beside_exec(listed: &[String]) -> Option<String> {
    if !listed.iter().any(|c| c == "exec") {
        return None;
    }
    let withheld: Vec<String> = shell_tunnel::security::KNOWN_CAPABILITIES
        .iter()
        .filter(|known| !listed.iter().any(|held| held == *known))
        .map(|c| format!("`{c}`"))
        .collect();
    (!withheld.is_empty()).then(|| withheld.join(", "))
}

/// Refuse an explicit grant of an action that is not defined.
///
/// `--capabilities action:restart` with no such action issues a token that can
/// do nothing, and nothing would say so until a caller was refused — so it is
/// said at startup instead. `action:*` with no definitions at all is the same
/// mistake. Only what was written is checked: `operator` holds `action:*`
/// whether or not anything is defined, which is a preset being complete, not
/// a grant being wrong.
fn check_action_grants(
    explicit: &[String],
    actions: &shell_tunnel::actions::ActionSet,
) -> Result<(), String> {
    for grant in explicit {
        let Some(id) = grant.strip_prefix("action:") else {
            continue;
        };
        if id == "*" {
            if actions.is_empty() {
                return Err(format!(
                    "`{grant}` grants every named action, and none are defined. Pass --actions <FILE>."
                ));
            }
        } else if actions.get(id).is_none() {
            return Err(format!(
                "`{grant}` grants an action that is not defined. Define '{id}' in the --actions file, or correct the name."
            ));
        }
    }
    Ok(())
}

/// Refuse an explicit grant of a service that is not exposed — the pair of
/// [`check_action_grants`], for the same reason.
fn check_expose_grants(
    explicit: &[String],
    exposes: &shell_tunnel::expose::ExposeSet,
) -> Result<(), String> {
    for grant in explicit {
        let Some(name) = grant.strip_prefix("expose:") else {
            continue;
        };
        if name == "*" {
            if exposes.is_empty() {
                return Err(format!(
                    "`{grant}` grants every exposed service, and none are exposed. Pass --expose <NAME=URL>."
                ));
            }
        } else if exposes.get(name).is_none() {
            return Err(format!(
                "`{grant}` grants a service that is not exposed. Expose '{name}' with --expose, or correct the name."
            ));
        }
    }
    Ok(())
}

/// The `Exposed:` lines: each service, where it goes, and the one thing an
/// operator has to know before relying on it.
fn expose_banner(
    exposes: &shell_tunnel::expose::ExposeSet,
    auth_enabled: bool,
    shared: Option<&CapabilitySet>,
) -> Vec<String> {
    if exposes.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = exposes
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let label = if i == 0 {
                "Exposed:     "
            } else {
                "             "
            };
            format!("{label}/x/{}/ -> {}", e.name, e.url())
        })
        .collect();
    // Many local services take no credential of their own, on the reasoning
    // that only this machine can reach them. Exposed, this server's key is
    // the only door they have — and without auth, there is none.
    lines.push(if auth_enabled {
        "             the key goes in X-Shell-Tunnel-Key; a service that checks no credential of its own is guarded by that key alone".to_string()
    } else {
        "             no key is checked on this server, so anything that reaches it reaches these services".to_string()
    });
    // The shared keys' scope may not reach them at all: `operator` — the
    // default on a reachable server — does not hold `expose:*`, on purpose.
    // Said here, at startup, rather than discovered as a 403 by the caller.
    if let Some(set) = shared.filter(|_| auth_enabled) {
        let unreached: Vec<&str> = exposes
            .iter()
            .filter(|e| {
                !set.satisfies(&shell_tunnel::expose::capability_for(&e.name))
                    && !set.satisfies(shell_tunnel::expose::ANY_EXPOSE)
            })
            .map(|e| e.name.as_str())
            .collect();
        if !unreached.is_empty() {
            lines.push(format!(
                "             keys from -k / api_keys cannot reach {} — add the grant: --preset operator --capabilities expose:{}",
                unreached
                    .iter()
                    .map(|n| format!("`{n}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
                if unreached.len() == 1 { unreached[0] } else { "*" }
            ));
        }
    }
    lines
}

/// Whether a scope withholds any capability that exists today.
///
/// Until 0.32.0 `operator` did not: it held every one of `KNOWN_CAPABILITIES`,
/// so a token scoped to it reached every route a wildcard token did — verified
/// then by issuing one and walking the routes. Since 0.32.0 it withholds
/// `expose:*`, and the banner names that one thing
/// ([`withheld_beside_exec`]) rather than letting the preset name stand for a
/// boundary or for the lack of one.
fn narrows_something(listed: &[String]) -> bool {
    !shell_tunnel::security::KNOWN_CAPABILITIES
        .iter()
        .all(|known| listed.iter().any(|held| held == known))
}

/// The upload chunk size this server will advertise to a caller that reached
/// it directly — including over a Phase 3 direct-connect socket, which never
/// carries `relay::proxy::VIA_RELAY_FRAME_LIMIT_HEADER` even on a relay-joined
/// device. See [`resolve_relayed_chunk_size`] for the size a relay-forwarded
/// request gets instead.
///
/// Two inputs, in precedence order: an explicit `--fs-chunk-size`, then the
/// direct default. Whether this device joined a relay no longer enters this
/// decision — that used to be the only signal available, before
/// `relay::mod`'s device-forwarding handler started marking a forwarded
/// request as such (`VIA_RELAY_FRAME_LIMIT_HEADER`, added for `download`'s
/// early-rejection check and reused here). Gathered into one function rather
/// than left inline because two places now need the answer — the banner
/// reports it and `AppState` is built from it — and a second copy of this
/// decision is a second place for the two to disagree about what the server
/// is actually advertising.
///
/// Exits the process for an out-of-range explicit value rather than clamping:
/// a chunk at or above the relay's body ceiling makes every relayed transfer
/// answer 413, and that symptom reads as a server bug rather than as the
/// misconfiguration it is.
fn resolve_chunk_size(args: &shell_tunnel::cli::Args) -> usize {
    let Some(size) = args.fs_chunk_size else {
        return shell_tunnel::fs::DEFAULT_CHUNK_SIZE;
    };

    if size == 0 || size >= shell_tunnel::fs::MAX_CHUNK_SIZE {
        // Derived, not spelled out. The bound the check applies and the bound
        // the message quotes were two independent facts, and only one of them
        // is enforced by anything: `MAX_CHUNK_SIZE` moving would have left this
        // line confidently naming a number that is no longer the limit, in the
        // reassuring direction (a range wider or narrower than the real one).
        let highest = shell_tunnel::fs::MAX_CHUNK_SIZE - 1;
        eprintln!("--fs-chunk-size {size} is out of range.");
        eprintln!("It must be between 1 and {highest} bytes: a relayed request body is capped at 8 MiB, so a larger chunk fails with 413 on every relayed transfer.");
        eprintln!("Size is not the only relay constraint — a relayed chunk must also finish inside the relay's 120s request deadline, which is why a request that crosses a relay is advertised a smaller size than this ceiling allows.");
        std::process::exit(2);
    }

    // An explicit value wins — the operator may know their link is fast — but
    // on a relay-joined device a value above the relay-safe size is the exact
    // configuration that fails at zero bytes with a `504`, so it is worth
    // saying out loud rather than leaving the operator to rediscover it from
    // a stalled upload. A warning, not a refusal: the size is only unsafe if
    // the relay->device leg is slow, and this process cannot see that leg.
    if args.relay_url.is_some() && size > shell_tunnel::fs::RELAY_CHUNK_SIZE {
        let safe = shell_tunnel::fs::RELAY_CHUNK_SIZE;
        errln!("warning: --fs-chunk-size {size} is larger than the {safe} bytes this device would otherwise advertise over a relay.");
        errln!("         A relayed request body is forwarded whole and must complete inside the relay's 120s deadline, so an oversized chunk fails at 0 bytes with 504 on a slow link rather than transferring slowly.");
        errln!("         Drop the flag to use the relay-safe size for a relayed request.");
    }
    size
}

/// The upload chunk size advertised to a caller whose request crossed a relay
/// (`relay::proxy::VIA_RELAY_FRAME_LIMIT_HEADER` present) — see
/// [`resolve_chunk_size`] for the direct-caller size `chunk_size` names here.
///
/// Explicit wins, same as `resolve_chunk_size`: `--fs-chunk-size` sets the
/// ceiling for both a direct and a relayed request alike, so the warning that
/// function prints for an oversized explicit value stays true rather than
/// becoming a lie once this function silently capped it back down. Only the
/// *default* (no `--fs-chunk-size`) differs by path — `RELAY_CHUNK_SIZE`
/// instead of `DEFAULT_CHUNK_SIZE`, because only the relayed leg is bound by
/// `relay::proxy::REQUEST_TIMEOUT`.
fn resolve_relayed_chunk_size(args: &shell_tunnel::cli::Args, chunk_size: usize) -> usize {
    match args.fs_chunk_size {
        Some(_) => chunk_size,
        None => shell_tunnel::fs::RELAY_CHUNK_SIZE,
    }
}

/// Whether the file API is the whole of what a token this server issues holds.
///
/// True exactly when authentication is on and the token reaches `fs.read` or
/// `fs.write` without holding `exec`. That is the one shape for which
/// `--fs-root` confines anything: with `exec` the file API grants no reach the
/// token did not already have, so its absence is not a hazard worth a line.
///
/// Decided from the *resolved* capability set rather than the preset name, so
/// it cannot drift from what the router enforces — and so it covers
/// `--capabilities fs.read` as readily as `--preset file-read`. `None` is the
/// full-control default, which is the wildcard: `satisfies` answers `true` for
/// `exec` there, so the wildcard falls out of the same test rather than needing
/// its own arm.
///
/// `auth_enabled` is not a refinement of that test but a precondition for it
/// meaning anything. With authentication off, `capability_auth_middleware`
/// (`src/api/router.rs`) returns before a token is ever looked for, so every
/// route is open — `exec` included — no matter what `--preset` or
/// `security.auth.preset` says. Describing such a server as holding a scope
/// without `exec` would be false in the reassuring direction, on the one
/// surface meant to be trusted. Reachable with `--no-auth --preset file-read`
/// and with `auth.enabled: false` alongside a preset in a config file; an
/// exposed server cannot reach it, since the posture turns authentication on
/// and refuses `--no-auth`.
fn file_scope_is_the_whole_grant(auth_enabled: bool, capabilities: Option<&CapabilitySet>) -> bool {
    let Some(set) = capabilities.filter(|_| auth_enabled) else {
        return false;
    };
    !set.satisfies("exec") && (set.satisfies("fs.read") || set.satisfies("fs.write"))
}

/// The note printed beside an enrolment token this process generated.
///
/// The certificate is the contrast that makes this worth saying: a self-signed
/// one is written to disk and reused, so its fingerprint survives a restart and
/// the join lines built around it keep working. The enrolment token is
/// generated the same way and kept nowhere, so a relay restarted without
/// `--enroll-token` invalidates every attached device's join line at once — and
/// the devices do not report it, they retry in backoff against a token the
/// relay no longer knows. Nothing said so at the one moment an operator is
/// looking at the token.
///
/// Aligned to the fourteen columns the labels above it use, so it reads as a
/// continuation of the line it qualifies rather than a new fact.
fn generated_enroll_token_note() -> &'static str {
    "              not saved: a restart generates a new one and every attached device's join line stops working. Pass --enroll-token-file or --enroll-token to keep it across restarts."
}

/// The `API key:` banner line for a key this process generated, with the note
/// that it does not survive a restart.
///
/// One function because there are three places that announce a generated key —
/// a bare bind, a relay attach, and a tunnel's banner — and each used to build
/// the line itself. That is how the note came to be missing here in the first
/// place: the same warning was written once, for the enrolment token, and the
/// key's three sites were not one place to add it to.
///
/// The two credentials fail identically. `Config::ensure_api_key` pushes the
/// key into the in-memory list and writes it nowhere, exactly as the enrolment
/// token is generated and kept nowhere, so a restart issues a different one and
/// every caller configured with the old value is refused.
///
/// Behind a relay it is the harder of the two to read. A device names itself
/// after the machine, so its public URL is *deliberately* stable across
/// restarts — the address an operator handed out goes on working while the key
/// behind it rotates. The enrolment token at least fails visibly, as devices
/// that cannot attach; this one leaves a live URL refusing everyone.
///
/// The note is indented to the column the values above it start at, so it reads
/// as a qualifier of the line it follows rather than as a new fact.
fn generated_api_key_lines(key: &str) -> String {
    format!("API key:     {key}   (generated)\n             not saved: a restart generates a new one and every existing caller is refused. Pass --api-key (or SHELL_TUNNEL_API_KEY) to keep it across restarts.")
}

/// The banner line for `--kill-orphans`, which is empty unless the flag is on.
///
/// The deviation is the signal, as it is for the generated key and the upload
/// chunk size: a server behaving the documented way says nothing. What makes
/// this one worth a line is that the flag *reverses* a promise `--help` makes
/// in as many words — "a daemon started on purpose is meant to outlive the
/// request" — and until 0.21.1 a device running with it printed a banner not
/// one byte different from a device running without it. An operator inheriting
/// such a server, whose deployment daemon then dies with the request that
/// started it, had nothing to read: not the banner, not the response, not the
/// audit trail. Only the process's own command line said so.
///
/// Unlike [`posture_banner`] this does not go quiet on a local bind. The reach
/// of a token is a property of exposure; what happens to a process a command
/// leaves behind is not.
/// Why `--follow-relay-updates` cannot be honoured by this start, as the lines
/// to print — or `None` when it can (or was not asked for).
///
/// Checked before anything is served: an update that could never be applied
/// is refused at startup, not discovered on the day a relay is upgraded.
fn follow_refusal(args: &Args, key_generated: bool) -> Option<Vec<String>> {
    if !args.follow_relay_updates {
        return None;
    }
    if args.relay_url.is_none() {
        return Some(vec![
            "Configuration error: --follow-relay-updates requires --relay".to_string(),
            "A device follows the version of the relay it attaches to.".to_string(),
        ]);
    }
    #[cfg(not(all(feature = "self-update", feature = "relay-client")))]
    {
        let _ = key_generated;
        Some(vec![
            "Configuration error: this build cannot update itself.".to_string(),
            "Rebuild with `--features self-update,relay-client`.".to_string(),
        ])
    }
    #[cfg(all(feature = "self-update", feature = "relay-client"))]
    {
        if key_generated {
            return Some(vec![
                "Configuration error: --follow-relay-updates needs a fixed API key.".to_string(),
                "This start generated one, and an update restarts the process, which would generate another and lock out whoever holds this one.".to_string(),
                "Pass -k <KEY>, or set api_key in the config file.".to_string(),
            ]);
        }
        let replaceable = std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| shell_tunnel::update::swap::can_replace(&exe));
        if let Err(e) = replaceable {
            return Some(vec![
                format!("Configuration error: --follow-relay-updates cannot replace this binary: {e}"),
                "An update is written next to the executable; the account running this device must be able to create files there.".to_string(),
            ]);
        }
        None
    }
}

/// Why a Windows service cannot follow relay updates, as lines to print, or
/// `None` when it can. A service comes back as the new binary only by being
/// restarted, and the SCM restarts an exit on purpose only when told to.
#[cfg(all(windows, feature = "self-update", feature = "relay-client"))]
fn service_follow_refusal(name: &str, restarts: Result<bool, String>) -> Option<Vec<String>> {
    let why = match restarts {
        Ok(true) => return None,
        Ok(false) => "this service is not restarted when it ends with a failure".to_string(),
        Err(e) => format!("its restart policy could not be read: {e}"),
    };
    Some(vec![
        format!("Configuration error: --follow-relay-updates on a Windows service needs a restart policy — {why}."),
        "Set one (as an administrator), then start the service again:".to_string(),
        format!("  sc.exe failure {name} reset= 86400 actions= restart/5000"),
        format!("  sc.exe failureflag {name} 1"),
    ])
}

#[cfg(windows)]
fn is_service() -> bool {
    winservice::is_service()
}

#[cfg(not(windows))]
fn is_service() -> bool {
    false
}

/// The banner lines announcing that this device follows its relay's version.
/// `unsupervised` is a Windows console run, which an update ends for good.
fn follow_banner(follow: bool, unsupervised: bool) -> Vec<String> {
    if !follow {
        return Vec::new();
    }
    let mut lines = vec![
        "Updates:     follows the relay's version when idle (--follow-relay-updates)".to_string(),
    ];
    if unsupervised {
        lines.push(
            "             an update ends this process; nothing here will start it again — run it as a service"
                .to_string(),
        );
    }
    lines
}

fn orphan_banner(kill_orphans: bool) -> Vec<String> {
    if !kill_orphans {
        return Vec::new();
    }
    // Two calls rather than one continued literal: `cargo fmt` folds a
    // backslash continuation inside a string into a run of spaces, and this
    // repository has shipped user-facing text that way four times.
    vec![
        "Orphans:     killed when the command ends (--kill-orphans)".to_string(),
        "             a process a command leaves running does NOT outlive its request on this device".to_string(),
    ]
}

/// The banner lines announcing the posture. Local is an empty list — with
/// nothing narrowed there is nothing to report.
///
/// The strings come out of a function so that tests can hold them in place.
/// User-facing text in this repository has broken four times, every one of
/// them somewhere no test was looking.
///
/// `scope` is the shared scope of the `-k` / `api_keys` keys, and `shared_key`
/// says whether there are any. `named` are the keys from `security.auth.tokens`,
/// each with its own scope. With none of those the banner says "tokens are
/// scoped to …", which is then true of every token; with some, that sentence
/// would describe keys that do not hold it, so each key is named instead.
fn posture_banner(
    posture: Posture,
    scope: &TokenScope,
    shared_key: bool,
    named: &[(String, TokenScope)],
    audit_log: Option<&Path>,
    allow_host_given: bool,
) -> Vec<String> {
    if posture == Posture::Local {
        return Vec::new();
    }
    if !named.is_empty() {
        let mut lines =
            vec!["Reachable:   from other machines — each key holds its own scope:".to_string()];
        if shared_key {
            lines.push(format!(
                "             keys from -k / api_keys: {}",
                describe_scope(scope)
            ));
        }
        for (label, scope) in named {
            lines.push(format!(
                "             token '{label}': {}",
                describe_scope(scope)
            ));
        }
        return finish_posture_banner(lines, audit_log, allow_host_given);
    }
    // The wildcard line deliberately avoids the word "scoped": the wildcard is
    // the absence of scoping, and this line is the only place a consumer
    // confirms which of the two they have.
    //
    // A scope is also never described as narrowing when it does not. `operator`
    // — the preset a promoted server picks for itself — holds all five of
    // `KNOWN_CAPABILITIES`, so "scoped to `operator`, not wildcard" sat under
    // the `Reachable:` label reading as *and in exchange this much was taken
    // away*, when nothing was: an `operator` token meets no `403` on any route
    // that exists. The capabilities are named instead, which lets a reader see
    // the grant rather than be told a word for it.
    let lines = match scope {
        TokenScope::Wildcard => vec!["Reachable:   from other machines — tokens hold the wildcard `*`: every capability, including any added in later versions".to_string()],
        TokenScope::Preset { name, listed } => scope_lines(&format!("`{name}`: "), listed),
        // Each capability is backticked, as the `Preset` arm backticks its
        // name: unquoted, a bare list reads as running into the prose after it.
        TokenScope::Explicit(listed) => scope_lines("", listed),
    };
    // `--allow-host` is read only on a loopback bind with no public path, and
    // that is exactly the posture this function returns early for — so on
    // every line below it the flag did nothing at all. Turning the check off
    // here is right: a published server is reached under a name it may not
    // know (the tunnel provider assigns one, a relay routes by path), and host
    // checking answers DNS rebinding rather than being access control, so
    // there is no rebinding to stop and a check would refuse legitimate
    // traffic. What was wrong is that a flag asking for a defence was
    // discarded in silence. The banner already exists to say what is actually
    // in force; this is one more thing that is not.
    finish_posture_banner(lines, audit_log, allow_host_given)
}

/// The lines every exposed banner ends with, whatever it said about scope.
fn finish_posture_banner(
    mut lines: Vec<String>,
    audit_log: Option<&Path>,
    allow_host_given: bool,
) -> Vec<String> {
    if allow_host_given {
        lines.push(
            "             --allow-host was not applied — a published server answers to any Host, since it is reached under names it cannot know".to_string(),
        );
    }
    if let Some(path) = audit_log {
        lines.push(format!("Audit trail: {}", path.display()));
    }
    lines
}

/// One key's scope on one line, for a banner that names keys one by one.
///
/// Says "nothing withheld" where that is true, for the reason `scope_lines`
/// does: a preset name is not a boundary when it holds everything.
fn describe_scope(scope: &TokenScope) -> String {
    let (prefix, listed) = match scope {
        TokenScope::Wildcard => {
            return "the wildcard `*` — every capability, including any added later".to_string()
        }
        TokenScope::Preset { name, listed } => (format!("`{name}`: "), listed),
        TokenScope::Explicit(listed) => (String::new(), listed),
    };
    let quoted: Vec<String> = listed.iter().map(|c| format!("`{c}`")).collect();
    let mut text = format!("{prefix}{}", quoted.join(", "));
    if !narrows_something(listed) {
        text.push_str(" (every capability this version defines — nothing withheld today)");
    } else if let Some(withheld) = withheld_beside_exec(listed) {
        text.push_str(&format!(
            " (every capability this version defines except {withheld})"
        ));
    }
    text
}

/// The certificate lines of the relay banner.
///
/// `covered` are the names the certificate on disk is genuinely valid for;
/// `missing` are the names this run asked for and did not get. That split only
/// exists because a certificate is reused across restarts: this used to print
/// the names it had *requested*, so a relay started with a `--public-base` its
/// certificate predates announced coverage it did not have — and then offered
/// `--relay-ca` as an alternative that could not verify the very name it had
/// just failed to cover.
///
/// The strings come out of a function so that tests can hold them in place.
/// User-facing text in this repository has broken five times, every one of them
/// somewhere no test was looking.
#[cfg(feature = "tls")]
fn certificate_banner(
    generated: bool,
    covered: &[String],
    missing: &[String],
    cert: Option<&Path>,
    key: Option<&Path>,
    fingerprint_known: bool,
) -> Vec<String> {
    let mut lines = Vec::new();
    if generated {
        lines.push("Generated a self-signed certificate; restarts reuse it.".to_string());
    }
    if !covered.is_empty() {
        lines.push(format!("Certificate covers: {}", covered.join(", ")));
    }
    if missing.is_empty() {
        // The join line already carries the trust anchor when the fingerprint
        // is known; telling the operator to copy the certificate as well
        // contradicts it, and that contradiction is exactly what a first-time
        // operator trips over. The copy instruction survives only as the
        // fallback for a certificate whose fingerprint could not be read.
        if let Some(cert) = cert {
            if fingerprint_known {
                lines.push(
                    "Nothing needs copying: the fingerprint in the join line is the trust anchor."
                        .to_string(),
                );
                lines.push(format!(
                    "(Alternative: copy {} to devices and join with --relay-ca.)",
                    cert.display()
                ));
            } else {
                lines.push(format!(
                    "Copy {} to each device for --relay-ca.",
                    cert.display()
                ));
            }
        }
        return lines;
    }

    let absent = missing.join(", ");
    // Why a name is absent has two answers and only one of them is ever true of
    // a given run. Saying "it was reused" of a certificate this run generated
    // would put a new false sentence where the old one stood.
    if generated {
        lines.push(format!("             but not {absent} — a name has to be a DNS name or an IP address to go into a certificate, and that one is neither."));
    } else {
        lines.push(format!("             but not {absent} — an existing certificate is reused rather than reissued, so a name added to --public-base afterwards is not in it."));
    }
    if fingerprint_known {
        lines.push("             Devices joining with --relay-fingerprint are unaffected: it pins this certificate and never checks the name.".to_string());
    }
    lines.push(format!("             --relay-ca cannot be used for {absent} — a device dialling that name refuses this certificate."));
    if let (Some(cert), Some(key)) = (cert, key) {
        lines.push(format!(
            "             To reissue: stop the relay, delete {} and {}, and start it again.",
            cert.display(),
            key.display()
        ));
        lines.push("             Every device pinning the old fingerprint then has to be given the new one.".to_string());
    }
    lines
}

/// Start logging as the flags ask, or end the run saying why it cannot.
///
/// A log file that was asked for and cannot be used ends startup: going on
/// without it loses the log exactly where nobody reads stderr, which is what
/// the flag is for.
fn start_logging(args: &Args, filter: &str) {
    let Some(path) = args.log_file.as_deref() else {
        return logging::init(filter);
    };
    if let Err(why) = check_log_file(
        path,
        args.audit_log
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_AUDIT_LOG)),
        args.fs_root.as_deref(),
        args.checkpoint_root.as_deref(),
    ) {
        eprintln!("--log-file {} cannot be used: {why}", path.display());
        std::process::exit(2);
    }
    if let Err(e) = logging::init_with_file(filter, path, args.log_rotation_limit()) {
        eprintln!("--log-file {} cannot be used: {e}", path.display());
        eprintln!("The parent directory must exist and be writable.");
        std::process::exit(1);
    }
}

/// Refuse a log file the file API could change, or one that is the audit trail.
///
/// Checked before either file is opened, so a refused start writes to neither.
/// `audit_log` is the default trail's path when none was named: a reachable
/// server writes one there without being asked.
fn check_log_file(
    log_file: &Path,
    audit_log: &Path,
    fs_root: Option<&Path>,
    checkpoint_root: Option<&Path>,
) -> Result<(), String> {
    let log = location(log_file).map_err(|e| e.to_string())?;
    if location(audit_log).is_ok_and(|audit| audit == log) {
        return Err("it is the audit trail, which is one JSON object per line".to_string());
    }
    if let Some(root) = fs_root {
        let root = root
            .canonicalize()
            .map_err(|e| format!("it cannot be checked against --fs-root: {e}"))?;
        if log.starts_with(&root) {
            return Err(format!(
                "it resolves inside --fs-root {}, where an fs.write token could delete or overwrite it",
                root.display()
            ));
        }
    }
    if let Some(root) = checkpoint_root {
        let inside = shell_tunnel::checkpoint::is_within(log_file, root)
            .map_err(|e| format!("it cannot be checked against --checkpoint-root: {e}"))?;
        if inside {
            return Err(format!(
                "it is inside --checkpoint-root {}: every checkpoint would hold the log, and restoring one would change it",
                root.display()
            ));
        }
    }
    Ok(())
}

/// Where a file is, or will be once it is created.
fn location(path: &Path) -> std::io::Result<PathBuf> {
    if let Ok(existing) = path.canonicalize() {
        return Ok(existing);
    }
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path names no file")
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok(parent.canonicalize()?.join(name))
}

/// The checkpoints the flags ask for, refusing a placement that would undo a
/// protection the other flags give.
fn open_checkpoints(
    args: &Args,
    jail: Option<&Path>,
    audit_log: Option<&Path>,
) -> Result<Option<shell_tunnel::checkpoint::Checkpoints>, String> {
    use shell_tunnel::checkpoint::{is_within, Checkpoints};

    let Some(settings) = args.checkpoint_settings()? else {
        return Ok(None);
    };
    let within = |flag: &str, inner: &Path, outer: &Path| {
        is_within(inner, outer)
            .map_err(|e| format!("{flag} {} cannot be checked: {e}", inner.display()))
    };
    if let Some(jail) = jail {
        if !within("--checkpoint-root", &settings.root, jail)? {
            return Err(format!(
                "--checkpoint-root {} is outside --fs-root {}",
                settings.root.display(),
                jail.display()
            ));
        }
        if within("--checkpoint-store", &settings.store, jail)?
            || within("--fs-root", jail, &settings.store)?
        {
            return Err(format!(
                "--checkpoint-store {} overlaps --fs-root {}: a token holding the file API could change or remove the checkpoints",
                settings.store.display(),
                jail.display()
            ));
        }
    }
    if let Some(log) = audit_log {
        if within("--audit-log", log, &settings.root)? {
            return Err(format!(
                "--audit-log {} is inside --checkpoint-root {}: restoring a checkpoint would change the trail. Pass --audit-log with a path outside it",
                log.display(),
                settings.root.display()
            ));
        }
    }
    Checkpoints::open(settings)
        .map(Some)
        .map_err(|e| format!("checkpoints cannot be set up: {e}"))
}

/// What is checkpointed, where, and within which limits.
fn checkpoint_banner(report: &shell_tunnel::checkpoint::Report, machine_wide: bool) -> Vec<String> {
    let limits = &report.limits;
    let mut lines = vec![format!(
        "Checkpoints: {}, kept in {} (at most {}, {} bytes)",
        report.root, report.store, limits.keep, limits.max_bytes
    )];
    if machine_wide {
        lines.push(
            "             the checkpoint store is within the file API's reach — nothing is outside a machine-wide file API"
                .to_string(),
        );
    }
    lines
}

/// Whether `audit_log`'s canonical location sits under `fs_root`.
///
/// `fs_root` is expected already canonicalised (`FsRoot::new` does this
/// once, at construction). `audit_log` itself is checked by canonicalising
/// its *parent* and rejoining the file name lexically, rather than
/// canonicalising the whole path: this check runs before the audit sink is
/// created (see the call site), so in the common case — first startup —
/// `audit_log` does not exist yet at all, only the directory it will be
/// created in does. Canonicalising the whole path would fail with
/// `NotFound` on every first run, making this unusable for the exact case
/// it exists to guard.
///
/// A canonicalise failure (the parent directory does not exist, or is not
/// readable) is reported as `Err`, not folded into `Ok(false)`: an inability
/// to prove containment is not proof of its absence, and the caller refuses
/// to start on `Err` rather than treating it as "probably fine" — see the
/// call site's own comment. In practice this `Err` is not expected to fire
/// before `AuditSink::file_with_limit`'s own parent-must-exist requirement
/// would already have refused startup a different way; it is handled
/// explicitly here anyway rather than assumed unreachable.
fn audit_log_is_inside_fs_root(audit_log: &Path, fs_root: &Path) -> std::io::Result<bool> {
    let file_name = audit_log.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit log path has no file name",
        )
    })?;
    let parent = match audit_log.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        // A bare filename (`"audit.jsonl"`, no directory component) resolves
        // relative to the current directory — the same place
        // `OpenOptions::open` would later resolve it, so this must match.
        _ => Path::new("."),
    };
    Ok(parent.canonicalize()?.join(file_name).starts_with(fs_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_follow_banner_says_so_and_warns_an_unsupervised_run() {
        assert!(follow_banner(false, true).is_empty());
        let supervised = follow_banner(true, false);
        assert_eq!(
            supervised,
            ["Updates:     follows the relay's version when idle (--follow-relay-updates)"]
        );
        let console = follow_banner(true, true);
        assert_eq!(console.len(), 2);
        assert!(console[1].contains("nothing here will start it again"));
    }

    #[cfg(all(windows, feature = "self-update", feature = "relay-client"))]
    #[test]
    fn a_service_without_a_restart_policy_is_told_the_two_commands() {
        assert_eq!(service_follow_refusal("st", Ok(true)), None);
        let lines = service_follow_refusal("st", Ok(false)).unwrap();
        assert!(lines[0].contains("not restarted when it ends with a failure"));
        // The same two lines docs/USAGE.md gives, for this service's name.
        assert_eq!(
            lines[2].trim(),
            "sc.exe failure st reset= 86400 actions= restart/5000"
        );
        assert_eq!(lines[3].trim(), "sc.exe failureflag st 1");
        let unreadable = service_follow_refusal("st", Err("denied".into())).unwrap();
        assert!(unreadable[0].contains("could not be read: denied"));
    }

    #[cfg(all(feature = "self-update", feature = "relay-client"))]
    #[test]
    fn an_updated_ending_is_a_failure_with_status_4() {
        // A failure so every supervisor's restart policy brings the device back
        // as the new binary; 4 so a log tells it from a crash.
        let exit = exit_for(Err(shell_tunnel::ShellTunnelError::Updated));
        assert_eq!(
            exit,
            Exit {
                code: 4,
                failed: true
            }
        );
        #[cfg(windows)]
        assert_eq!(
            winservice::exit_codes_for_test(Some(exit)),
            (
                windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR,
                4
            )
        );
    }

    /// Nothing in the test suite reaches `async_main` (no test binds a real
    /// server from CLI args), so this is a direct unit test of the pure
    /// comparison. `tests/main_startup_e2e.rs` covers the other half — that
    /// `async_main` actually calls this rather than merely computing the
    /// right boolean nobody consults.
    ///
    /// The audit log file itself is deliberately never created here: this
    /// check runs before the audit sink exists (see the call site in
    /// `async_main`), so in the case that matters — first startup — only the
    /// parent directory exists yet. A test that created the file first would
    /// not catch a regression back to whole-path canonicalisation.
    #[test]
    fn audit_log_under_the_fs_root_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        let audit_log = root.join("audit.jsonl");

        let canonical_root = root.canonicalize().expect("canonicalize root");
        assert!(
            audit_log_is_inside_fs_root(&audit_log, &canonical_root)
                .expect("the parent directory exists"),
            "an audit log inside the root must be detected as inside it"
        );
    }

    #[test]
    fn audit_log_outside_the_fs_root_is_not_flagged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        let audit_log = dir.path().join("audit.jsonl");

        let canonical_root = root.canonicalize().expect("canonicalize root");
        assert!(
            !audit_log_is_inside_fs_root(&audit_log, &canonical_root)
                .expect("the parent directory exists"),
            "a sibling audit log must not be flagged as inside the root"
        );
    }

    /// A nested destination is still detected, not just a direct child —
    /// otherwise `--fs-root /srv/deploy --audit-log /srv/deploy/logs/audit.jsonl`
    /// would slip through the same way a direct child would have.
    #[test]
    fn a_nested_audit_log_under_the_fs_root_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("logs")).expect("mkdir root/logs");
        let audit_log = root.join("logs").join("audit.jsonl");

        let canonical_root = root.canonicalize().expect("canonicalize root");
        assert!(
            audit_log_is_inside_fs_root(&audit_log, &canonical_root)
                .expect("the parent directory exists"),
            "a nested audit log must be detected as inside the root too"
        );
    }

    #[test]
    fn an_exposed_run_gets_an_audit_trail_it_did_not_ask_for() {
        // Same shape as the self-signed certificate: being exposed is the
        // circumstance that justifies an exception to the "create no file
        // nobody asked for" rule.
        let derived = effective_audit_log(None, Posture::Exposed);
        assert_eq!(derived, Some(PathBuf::from(DEFAULT_AUDIT_LOG)));
    }

    #[test]
    fn a_local_run_still_creates_nothing() {
        assert_eq!(effective_audit_log(None, Posture::Local), None);
    }

    #[test]
    fn an_explicit_audit_path_wins_in_either_posture() {
        let chosen = PathBuf::from("/var/log/st.jsonl");
        assert_eq!(
            effective_audit_log(Some(&chosen), Posture::Exposed),
            Some(chosen.clone())
        );
        assert_eq!(
            effective_audit_log(Some(&chosen), Posture::Local),
            Some(chosen)
        );
    }

    /// Resolve a preset name the way `Config` does, for the tests below.
    fn resolved(name: &str) -> CapabilitySet {
        shell_tunnel::security::preset(name).expect("preset exists")
    }

    /// With keys scoped one by one, "tokens are scoped to `operator`" would be
    /// false of every token that is not — so each key is named with its own.
    #[test]
    fn named_tokens_are_each_described_and_the_shared_sentence_is_not_used() {
        let shared = token_scope(Some("operator"), Some(&resolved("operator")));
        let central: CapabilitySet = ["action:*"].into_iter().collect();
        let named = vec![("central".to_string(), token_scope(None, Some(&central)))];

        let text = posture_banner(Posture::Exposed, &shared, true, &named, None, false).join(
            "
",
        );
        assert!(!text.contains("tokens are scoped to"), "{text}");
        assert!(text.contains("each key holds its own scope"), "{text}");
        assert!(
            text.contains("keys from -k / api_keys: `operator`"),
            "{text}"
        );
        assert!(text.contains("defines except `expose:*`"), "{text}");
        assert!(text.contains("token 'central': `action:*`"), "{text}");

        // No shared key, no line about one.
        let text = posture_banner(Posture::Exposed, &shared, false, &named, None, false).join(
            "
",
        );
        assert!(!text.contains("api_keys"), "{text}");
    }

    #[test]
    fn the_exposed_banner_names_the_scope_and_the_trail() {
        // The default-promoted case: no preset and no capabilities were given,
        // so `harden_for_public_exposure` set `operator`.
        let path = PathBuf::from("shell-tunnel-audit.jsonl");
        let scope = token_scope(Some("operator"), Some(&resolved("operator")));
        let lines = posture_banner(Posture::Exposed, &scope, true, &[], Some(&path), false);
        let text = lines.join("\n");
        assert!(text.contains("Reachable:"), "{text}");
        assert!(
            text.contains("operator"),
            "must name the scope in force: {text}"
        );
        assert!(
            text.contains("shell-tunnel-audit.jsonl"),
            "must name the trail: {text}"
        );
        // Two facts never fold onto one line — a banner is skimmed, not read.
        assert!(lines.len() >= 2, "{lines:?}");
    }

    /// The defect this signature exists to fix: `--preset full-control` resolves
    /// to the wildcard, and the banner used to call it "scoped to `operator`"
    /// regardless — false on the one surface a consumer uses to confirm what a
    /// token can do.
    #[test]
    fn a_wildcard_scope_is_never_described_as_scoped() {
        let scope = token_scope(Some("full-control"), Some(&resolved("full-control")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");
        assert!(
            !text.contains("operator"),
            "a wildcard token must not be reported as `operator`: {text}"
        );
        assert!(
            !text.contains("scoped"),
            "the wildcard is the absence of scoping — saying `scoped` here is the lie being fixed: {text}"
        );
        assert!(
            text.contains("wildcard"),
            "it must say plainly that the token holds the wildcard: {text}"
        );
    }

    /// A scope that withholds nothing must not be presented as a boundary.
    ///
    /// `operator` is what a promoted server picks for itself, and it holds all
    /// five capabilities this version defines — a token scoped to it meets no
    /// `403` on any route that exists, confirmed by issuing one and walking
    /// them. The banner used to say "scoped to `operator`, not wildcard" under
    /// the `Reachable:` label, which reads as *reachable now, but narrowed in
    /// exchange*. Nothing was narrowed. The reassuring direction is the one
    /// this repository has been wrong in every time.
    #[test]
    fn a_scope_that_withholds_nothing_says_so() {
        let everything: CapabilitySet = shell_tunnel::security::KNOWN_CAPABILITIES
            .iter()
            .map(|c| c.to_string())
            .collect();
        let scope = token_scope(None, Some(&everything));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");

        for capability in shell_tunnel::security::KNOWN_CAPABILITIES {
            assert!(
                text.contains(capability),
                "a reader has to see the grant, not a word standing in for it — {capability} is missing: {text}"
            );
        }
        assert!(
            text.contains("nothing is withheld today"),
            "the banner must say outright that this scope takes nothing away: {text}"
        );
    }

    /// A grant naming a service nobody exposed is a key that can reach
    /// nothing; it is refused at startup, like an undefined action.
    #[test]
    fn a_grant_of_a_service_that_is_not_exposed_is_refused() {
        let exposes =
            shell_tunnel::expose::ExposeSet::parse(&["llm=http://127.0.0.1:8080"]).unwrap();
        let none = shell_tunnel::expose::ExposeSet::default();
        let grants = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert!(check_expose_grants(&grants(&["expose:llm", "exec"]), &exposes).is_ok());
        assert!(check_expose_grants(&grants(&["expose:*"]), &exposes).is_ok());
        let err = check_expose_grants(&grants(&["expose:llmm"]), &exposes).unwrap_err();
        assert!(err.contains("'llmm'"), "{err}");
        let err = check_expose_grants(&grants(&["expose:*"]), &none).unwrap_err();
        assert!(err.contains("--expose"), "{err}");
    }

    /// The banner says where each name goes, and — the part an operator needs
    /// before trusting it — what guards a service that checks nothing itself.
    #[test]
    fn the_expose_banner_names_each_service_and_what_guards_it() {
        let exposes = shell_tunnel::expose::ExposeSet::parse(&[
            "llm=http://127.0.0.1:8080/v1",
            "nb=http://localhost:8888",
        ])
        .unwrap();
        let text = expose_banner(&exposes, true, None).join(" | ");
        assert!(
            text.starts_with("Exposed:     /x/llm/ -> http://127.0.0.1:8080/v1"),
            "{text}"
        );
        assert!(text.contains("/x/nb/ -> http://localhost:8888"), "{text}");
        assert!(text.contains("X-Shell-Tunnel-Key"), "{text}");
        assert!(text.contains("guarded by that key alone"), "{text}");

        let open = expose_banner(&exposes, false, None).join(" | ");
        assert!(
            !open.contains("guarded by that key"),
            "no key is checked: {open}"
        );
        assert!(open.contains("no key is checked"), "{open}");
        assert!(expose_banner(&shell_tunnel::expose::ExposeSet::default(), true, None).is_empty());

        // `operator` — the default on a reachable server — does not reach
        // them, and the banner says how to grant it rather than leaving the
        // caller to find a 403.
        let operator = shell_tunnel::security::preset("operator").unwrap();
        let text = expose_banner(&exposes, true, Some(&operator)).join(" | ");
        assert!(text.contains("cannot reach `llm`, `nb`"), "{text}");
        assert!(
            text.contains("--preset operator --capabilities expose:*"),
            "{text}"
        );
        let granted: CapabilitySet = ["exec", "expose:llm"].into_iter().collect();
        let text = expose_banner(&exposes, true, Some(&granted)).join(" | ");
        assert!(
            text.contains(
                "cannot reach `nb` — add the grant: --preset operator --capabilities expose:nb"
            ),
            "{text}"
        );
    }

    /// `operator` withholds exactly one thing since 0.32.0, and says which.
    ///
    /// It holds `exec`, so the banner's list alone would read as "everything";
    /// the one item it lacks is its whole boundary and has to be named.
    #[test]
    fn operator_names_the_one_capability_it_withholds() {
        let scope = token_scope(Some("operator"), Some(&resolved("operator")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join(" | ");
        assert!(
            text.contains("every capability this version defines except `expose:*`"),
            "{text}"
        );
        assert!(!text.contains("nothing is withheld"), "{text}");
    }

    /// And a scope that *does* narrow must not carry that qualifier.
    ///
    /// The pair matters: a fix that always printed "nothing is withheld" would
    /// satisfy the test above while telling a `file-read` operator their
    /// read-only token grants everything.
    #[test]
    fn a_scope_that_withholds_something_does_not_say_it_withholds_nothing() {
        let scope = token_scope(Some("file-read"), Some(&resolved("file-read")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");

        assert!(text.contains("fs.read"), "{text}");
        assert!(
            !text.contains("nothing is withheld"),
            "file-read holds one capability of five; saying nothing is withheld would be \
             false in the reassuring direction: {text}"
        );
        assert!(
            !text.contains("exec"),
            "a preset without exec must not name it: {text}"
        );
    }

    /// A `None` resolution is the legacy full-control default, which is also the
    /// wildcard — it must not be mistaken for "nothing granted".
    #[test]
    fn an_unresolved_scope_is_the_wildcard() {
        assert_eq!(token_scope(None, None), TokenScope::Wildcard);
    }

    #[test]
    fn an_explicit_preset_is_named_rather_than_the_promoted_one() {
        let scope = token_scope(Some("file-read"), Some(&resolved("file-read")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");
        assert!(text.contains("file-read"), "{text}");
        assert!(
            !text.contains("operator"),
            "the preset in force is file-read, not the default: {text}"
        );
    }

    #[test]
    fn an_explicit_capability_list_is_spelled_out() {
        let caps: CapabilitySet = ["exec", "fs.read"].into_iter().collect();
        let scope = token_scope(None, Some(&caps));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");
        assert!(text.contains("exec"), "{text}");
        assert!(text.contains("fs.read"), "{text}");
    }

    /// A preset with extra capabilities unioned on top holds more than the
    /// preset's name promises, so the name alone would understate the grant.
    #[test]
    fn a_preset_with_extras_is_listed_rather_than_named() {
        let mut caps = resolved("file-read");
        caps.insert("exec");
        let scope = token_scope(Some("file-read"), Some(&caps));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join("\n");
        assert!(
            !text.contains("file-read"),
            "naming the preset would hide the `exec` unioned on top of it: {text}"
        );
        assert!(text.contains("exec"), "{text}");
    }

    /// Capability order must not depend on `HashSet` iteration order, or the
    /// banner would differ between runs of the same configuration.
    #[test]
    fn an_explicit_capability_list_is_ordered() {
        let caps: CapabilitySet = ["session.read", "exec", "fs.read"].into_iter().collect();
        match token_scope(None, Some(&caps)) {
            TokenScope::Explicit(listed) => {
                assert_eq!(listed, vec!["exec", "fs.read", "session.read"]);
            }
            other => panic!("expected an explicit list, got {other:?}"),
        }
    }

    /// The presets drawn on the far side of the `exec` boundary: for these the
    /// file API is the entire grant, so a machine-wide one is the hazard the
    /// extra banner line names.
    #[test]
    fn the_file_presets_have_nothing_but_the_file_api() {
        assert!(file_scope_is_the_whole_grant(
            true,
            Some(&resolved("file-read"))
        ));
        assert!(file_scope_is_the_whole_grant(
            true,
            Some(&resolved("file-write"))
        ));
    }

    /// With authentication off there is no token: `capability_auth_middleware`
    /// returns before it looks for one, so `exec` answers every caller whatever
    /// the preset says. Claiming a scope without `exec` there would be a
    /// reassuring falsehood on the surface this banner exists to be trusted on.
    /// Reachable as `--no-auth --preset file-read`, and from a config file
    /// pairing `auth.enabled: false` with `security.auth.preset`.
    #[test]
    fn an_unauthenticated_server_has_no_token_to_describe() {
        assert!(!file_scope_is_the_whole_grant(
            false,
            Some(&resolved("file-read"))
        ));
        assert!(!file_scope_is_the_whole_grant(
            false,
            Some(&resolved("file-write"))
        ));
        let named: CapabilitySet = ["fs.read"].into_iter().collect();
        assert!(!file_scope_is_the_whole_grant(false, Some(&named)));
    }

    /// The line must not fire for a token holding `exec`: there a machine-wide
    /// file API grants nothing `exec` did not already reach, and printing a
    /// confinement warning would train operators to ignore it.
    #[test]
    fn a_token_holding_exec_is_not_confined_by_the_file_root() {
        assert!(!file_scope_is_the_whole_grant(
            true,
            Some(&resolved("operator"))
        ));
        assert!(!file_scope_is_the_whole_grant(
            true,
            Some(&resolved("full-control"))
        ));
        // The wildcard has no arm of its own — `satisfies("exec")` answers for
        // it. Asserted so that stays true if the predicate is rewritten.
        assert!(resolved("full-control").is_wildcard());
    }

    /// `None` is the legacy full-control default, which is the wildcard — not
    /// "nothing granted", which would make this the loudest possible line on
    /// the most permissive possible token.
    #[test]
    fn an_unresolved_scope_is_not_treated_as_file_only() {
        assert!(!file_scope_is_the_whole_grant(true, None));
    }

    /// Named capabilities reach the same state as `--preset file-read` and were
    /// always able to; deciding from the resolved set rather than the preset
    /// name is what makes this case covered rather than merely adjacent.
    #[test]
    fn an_explicit_file_capability_list_counts_too() {
        let read: CapabilitySet = ["fs.read"].into_iter().collect();
        assert!(file_scope_is_the_whole_grant(true, Some(&read)));

        let with_exec: CapabilitySet = ["fs.read", "exec"].into_iter().collect();
        assert!(!file_scope_is_the_whole_grant(true, Some(&with_exec)));

        // Neither half of the file API: nothing to confine, so nothing to say.
        let sessions: CapabilitySet = ["session.read"].into_iter().collect();
        assert!(!file_scope_is_the_whole_grant(true, Some(&sessions)));
    }

    /// A flag that asks for a defence and is then discarded has to say so.
    /// `--allow-host` is read only on a loopback bind with no public path;
    /// published, `Config::allowed_hosts` returns before it looks at the flag,
    /// and until this line nothing warned, refused, or logged. The operator
    /// believed the server answered to one name while it answered to every
    /// name — a silence in the reassuring direction.
    #[test]
    fn the_exposed_banner_says_allow_host_did_nothing() {
        let scope = token_scope(Some("operator"), Some(&resolved("operator")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, true).join(
            "
",
        );
        assert!(
            text.contains("--allow-host"),
            "the flag has to be named, not merely alluded to: {text}"
        );
        assert!(
            text.contains("not applied"),
            "and it has to say the flag did nothing: {text}"
        );
    }

    /// The other half: no line when the flag was not given. A banner that
    /// mentions every flag nobody passed is one nobody reads.
    #[test]
    fn the_exposed_banner_is_silent_about_an_allow_host_nobody_gave() {
        let scope = token_scope(Some("operator"), Some(&resolved("operator")));
        let text = posture_banner(Posture::Exposed, &scope, true, &[], None, false).join(
            "
",
        );
        assert!(!text.contains("--allow-host"), "{text}");
    }

    /// The relay prints a generated enrolment token and, until now, nothing
    /// else — while the self-signed certificate beside it *is* persisted, so
    /// an operator had every reason to assume the token was too. It is not,
    /// and the failure is silent on both ends: the relay forgets it, and the
    /// devices retry in backoff against a token nobody holds any more.
    #[test]
    fn a_generated_enroll_token_says_it_is_not_saved() {
        let note = generated_enroll_token_note();
        assert!(
            note.contains("not saved"),
            "the fact has to be stated, not implied: {note}"
        );
        assert!(
            note.contains("--enroll-token"),
            "and it has to name the flag that fixes it: {note}"
        );
        // The line qualifies `Enroll token:` above it, whose label is fourteen
        // columns wide. Left-aligned it reads as an unrelated fact.
        assert!(note.starts_with("              "), "{note:?}");
    }

    #[test]
    fn the_local_banner_says_nothing() {
        // Local is zero friction. Nothing was narrowed, so there is nothing
        // to report.
        assert!(
            posture_banner(Posture::Local, &TokenScope::Wildcard, true, &[], None, true).is_empty()
        );
    }

    /// The `Err` arm itself: a path whose *parent* cannot be canonicalised
    /// (nothing exists there) must not be silently treated as "not inside,
    /// proceed".
    #[test]
    fn an_uncheckable_audit_log_path_is_an_error_not_a_silent_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        let canonical_root = root.canonicalize().expect("canonicalize root");

        let never_created = dir.path().join("nonexistent").join("audit.jsonl");
        assert!(
            audit_log_is_inside_fs_root(&never_created, &canonical_root).is_err(),
            "a path whose parent cannot be canonicalised must surface as Err, not Ok(false)"
        );
    }

    /// The certificate banner exists only where TLS is served, so its tests
    /// live behind the same feature — otherwise the default build carries a
    /// function nothing calls.
    #[cfg(feature = "tls")]
    mod certificate {
        use super::super::*;

        fn names(listed: &[&str]) -> Vec<String> {
            listed.iter().map(|n| n.to_string()).collect()
        }

        fn cert_pair() -> (PathBuf, PathBuf) {
            (
                PathBuf::from("shell-tunnel-cert.pem"),
                PathBuf::from("shell-tunnel-key.pem"),
            )
        }

        /// The defect this signature exists to fix: a relay reusing a certificate
        /// that predates its `--public-base` announced `Certificate covers:` with
        /// that name on it. The certificate did not carry the name, so the one
        /// surface an operator checks said the opposite of the truth.
        #[test]
        fn a_name_the_certificate_lacks_is_never_reported_as_covered() {
            let (cert, key) = cert_pair();
            let lines = certificate_banner(
                false,
                &names(&["relay-host", "localhost"]),
                &names(&["relay.example.com"]),
                Some(&cert),
                Some(&key),
                true,
            );
            let covers = lines
                .iter()
                .find(|line| line.starts_with("Certificate covers:"))
                .expect("the covered names are still announced");

            assert!(
                !covers.contains("relay.example.com"),
                "an absent name must not appear on the coverage line: {covers}"
            );
            assert!(
                lines.iter().any(|line| line.contains("relay.example.com")),
                "and its absence has to be stated rather than left silent: {lines:?}"
            );
        }

        /// The second half of the same defect. Suppressing the false coverage line
        /// alone would leave the banner recommending, two lines further down, a
        /// join path that cannot verify the name it just failed to cover.
        #[test]
        fn a_certificate_missing_a_name_does_not_offer_the_ca_alternative() {
            let (cert, key) = cert_pair();
            let text = certificate_banner(
                false,
                &names(&["relay-host"]),
                &names(&["relay.example.com"]),
                Some(&cert),
                Some(&key),
                true,
            )
            .join("\n");

            assert!(
            !text.contains("Alternative: copy"),
            "the --relay-ca alternative cannot be offered for a name the certificate lacks: {text}"
        );
            assert!(
                text.contains("--relay-fingerprint"),
                "the path that does still work has to be named: {text}"
            );
        }

        /// An operator who cannot tell what to do next is only marginally better
        /// off than one who was told something false.
        #[test]
        fn a_missing_name_comes_with_the_way_out() {
            let (cert, key) = cert_pair();
            let text = certificate_banner(
                false,
                &names(&["relay-host"]),
                &names(&["relay.example.com"]),
                Some(&cert),
                Some(&key),
                true,
            )
            .join("\n");

            assert!(text.contains("shell-tunnel-cert.pem"), "{text}");
            assert!(text.contains("shell-tunnel-key.pem"), "{text}");
            assert!(
            text.contains("fingerprint"),
            "reissuing invalidates every pinned device, which is why it is not the default: {text}"
        );
        }

        /// Reuse is why the name is absent — but only on a run that reused. Saying
        /// it of a certificate this run generated would replace one false sentence
        /// with another.
        #[test]
        fn a_freshly_generated_certificate_is_not_blamed_on_reuse() {
            let (cert, key) = cert_pair();
            let text = certificate_banner(
                true,
                &names(&["relay-host"]),
                &names(&["under_score"]),
                Some(&cert),
                Some(&key),
                true,
            )
            .join("\n");

            assert!(
                !text.contains("reused rather than reissued"),
                "nothing was reused on this run: {text}"
            );
        }

        /// The unchanged path. Every name asked for is in the certificate, so the
        /// banner says what it always said.
        #[test]
        fn a_certificate_covering_everything_still_offers_the_ca_alternative() {
            let (cert, key) = cert_pair();
            let text = certificate_banner(
                false,
                &names(&["relay.example.com", "localhost"]),
                &[],
                Some(&cert),
                Some(&key),
                true,
            )
            .join("\n");

            assert!(text.contains("Certificate covers: relay.example.com, localhost"));
            assert!(text.contains("Nothing needs copying"), "{text}");
            assert!(text.contains("Alternative: copy"), "{text}");
            assert!(
                !text.contains("but not"),
                "nothing is missing, so nothing is withheld: {text}"
            );
        }

        /// Without a readable fingerprint the join line carries no anchor, so the
        /// sentence that calls fingerprint pinning unaffected would be false.
        #[test]
        fn an_unreadable_fingerprint_is_not_described_as_a_working_path() {
            let (cert, key) = cert_pair();
            let text = certificate_banner(
                false,
                &names(&["relay-host"]),
                &names(&["relay.example.com"]),
                Some(&cert),
                Some(&key),
                false,
            )
            .join("\n");

            assert!(
                !text.contains("are unaffected"),
                "there is no fingerprint in the join line to be unaffected: {text}"
            );
        }
    }
}
