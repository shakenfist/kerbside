//! kerbside-proxy: an inspection-first SPICE relay.
//!
//! It installs the rustls crypto provider, parses the CLI configuration
//! (mirroring `kerbside/config.py`), and initialises tracing, then stands up
//! the full connection path -- the plaintext (redirect-to-secure) and TLS SPICE
//! listeners, the gRPC client to the `KerbsideProxy` control service, the
//! per-connection handshake + authorization, the backend hypervisor connect,
//! and the inspection-first relay with its L0/L1 firewall enforcement -- behind
//! a concurrency cap, with a Prometheus `/metrics` endpoint and graceful
//! shutdown on SIGTERM/Ctrl-C.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use shakenfist_spice_protocol::link::SpiceStream;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Generated gRPC stubs for the KerbsideProxy control service.
pub mod pb {
    #![allow(dead_code, clippy::all, clippy::pedantic)]
    tonic::include_proto!("kerbside.rpc");
}

/// gRPC client for the KerbsideProxy control service over the UDS.
mod rpc;

/// The plaintext (insecure, redirect-to-secure) and TLS (secure) SPICE
/// listeners.
mod listen;

/// TLS acceptor construction (cert/key loading) for the secure listener.
mod tls;

/// The per-connection client-facing handshake + authorization.
mod session;

/// Admission control for connections that are not yet authorized.
mod limits;

/// The link capabilities offered to clients and forwarded to backends.
mod caps;

/// The backend leg: hypervisor connect (with the need_secured retry) + relay
/// handoff.
mod backend;

/// The relay's inspection policy seam (Policy/Verdict/Direction) and the
/// `EnforcingPolicy` L0/L1 firewall engine that fills it.
mod policy;

/// The compiled-in L1 message-type grammar table (per channel + direction).
/// Consulted by the firewall engine (`policy.rs`).
mod allowlist;

/// The inspection-first, per-message-framed SPICE relay.
mod relay;

/// Observation of spice-server's per-channel ACK window from the relay.
mod ackwindow;

/// The global Prometheus registry, metric helpers, and the `/metrics` hyper
/// server.
mod metrics;

/// The transcoding display channel (`--transcode-display`), built only with
/// the `transcode` cargo feature.
#[cfg(feature = "transcode")]
mod transcode;

/// A coarse cap on concurrently-relayed secure connections, enforced by a
/// `tokio::sync::Semaphore` taken in `session.rs` once the control plane has
/// authorized the connection. This is a blunt process-wide limit to bound
/// resource use under load; it could later become configurable (a CLI flag)
/// or be replaced with finer-grained backpressure. A connection that reaches
/// the cap waits for a permit (backpressure) rather than being refused.
const MAX_CONCURRENT_SESSIONS: usize = 1000;

/// A cap on connections in the client handshake -- past TLS, not yet
/// authorized -- at once. It refuses rather than queues, so a connection that
/// has proved nothing cannot make a legitimate client wait out its timeout.
/// Independent of [`MAX_CONCURRENT_SESSIONS`], so the process can hold both
/// this many handshakes and that many relaying sessions: size file
/// descriptors and memory for the sum, each handshake costing a task, a TLS
/// session and a freshly generated RSA key.
const MAX_PREAUTH_CONNECTIONS: usize = 1000;

/// Default for `--preauth-per-address`: 0, the bound off. The proxy sees the
/// TCP peer, and behind a TCP-mode load balancer or NAT (the Kolla-Ansible
/// deployment) that is one address for every client, so a nonzero default
/// would cap the whole deployment. A deployment that sees real client
/// addresses opts in; a SPICE session opens a connection per channel, around
/// half a dozen, so the value wants to be generous.
const DEFAULT_PREAUTH_PER_ADDRESS: usize = 0;

/// Kerbside SPICE proxy configuration. Defaults mirror `kerbside/config.py`
/// so the Python daemon can pass matching values when it spawns the proxy.
#[derive(Debug, Parser)]
#[command(name = "kerbside-proxy", about = "Kerbside SPICE proxy")]
struct Args {
    /// IPv4 address to bind the SPICE proxy listeners to.
    #[arg(long, default_value = "0.0.0.0")]
    vdi_address: String,

    /// Port to bind for secure (TLS) SPICE connections.
    #[arg(long, default_value_t = 5900)]
    secure_port: u16,

    /// Port to bind for insecure (redirect-to-secure) SPICE connections.
    #[arg(long, default_value_t = 5901)]
    insecure_port: u16,

    /// TLS host certificate for the proxy.
    #[arg(long, default_value = "/etc/pki/CA/certs/proxy.pem")]
    cert: PathBuf,

    /// Key for the proxy's TLS host certificate.
    #[arg(long, default_value = "/etc/pki/CA/certs/proxy-key.pem")]
    cert_key: PathBuf,

    /// CA certificate used to verify hypervisor SPICE servers.
    #[arg(long, default_value = "/etc/pki/CA/ca-cert.pem")]
    cacert: PathBuf,

    /// TLS host subject matching the one set for VDI proxies.
    #[arg(long, default_value = "C=US,O=Shaken Fist,CN=Kerbside Proxy")]
    host_subject: String,

    /// This proxy node's name, used for channel bookkeeping.
    #[arg(long, default_value = "kerbside")]
    node_name: String,

    /// Port to expose Prometheus metrics on.
    #[arg(long, default_value_t = 13003)]
    prometheus_port: u16,

    /// Address to bind the Prometheus /metrics server to. Defaults to
    /// loopback: the endpoint is unauthenticated, so it must not be exposed on
    /// the public VDI interface. Set to a management address (or 0.0.0.0
    /// behind a firewall) to scrape from another host.
    #[arg(long, default_value = "127.0.0.1")]
    metrics_address: String,

    /// Unix domain socket path for the KerbsideProxy gRPC service.
    #[arg(long, default_value = "/run/kerbside/api.sock")]
    api_socket: PathBuf,

    /// `TCP_NOTSENT_LOWAT` for each accepted client-leg socket, in bytes: the
    /// most unsent data the kernel queues before the relay's writes block.
    /// Off (0) by default: on a shaped link it moves the display backlog out
    /// of the proxy into spice-server's own socket buffer without making
    /// keypress-to-draw latency any better, because spice-server's per-channel
    /// ACK window, not the proxy, bounds the backlog. It does cut the kernel
    /// memory the proxy holds per session. See
    /// docs/performance/proxy-backpressure.md.
    #[arg(long, default_value_t = 0, value_parser = sockopt_bytes)]
    client_notsent_lowat_bytes: u32,

    /// `SO_RCVBUF` for each backend-leg (hypervisor) socket, in bytes. Caps the
    /// backlog the proxy accepts from spice-server while the client is slow.
    /// Linux clamps it to `net.core.rmem_max` and doubles it. Off (0) by
    /// default, leaving the kernel's receive autotuning alone, for the same
    /// reason as `--client-notsent-lowat-bytes`.
    #[arg(long, default_value_t = 0, value_parser = sockopt_bytes)]
    backend_rcvbuf_bytes: u32,

    /// The transcoding display channel's flags, in builds with the
    /// `transcode` feature.
    #[cfg(feature = "transcode")]
    #[command(flatten)]
    transcode: transcode::TranscodeArgs,

    /// Connections one source address may hold in the pre-authorization
    /// handshake, refused beyond that. 0 (the default) disables the
    /// per-address bound, which a deployment behind a TCP-mode load balancer
    /// or NAT needs: the proxy then sees one address for every client. See
    /// docs/proxy-architecture.md.
    #[arg(long, default_value_t = DEFAULT_PREAUTH_PER_ADDRESS)]
    preauth_per_address: usize,

    /// Enable debug-level logging.
    #[arg(long)]
    verbose: bool,

    /// Print the embedded gRPC contract hash and exit.
    #[arg(long)]
    contract_hash: bool,
}

/// The largest byte count accepted for `TCP_NOTSENT_LOWAT` and `SO_RCVBUF`.
///
/// Both reach the kernel through `setsockopt` as a signed `int`, so what a
/// value above `i32::MAX` means is left to each option's own handling of the
/// sign bit rather than refused: `TCP_NOTSENT_LOWAT` stores it into an
/// unsigned field, where `u32::MAX` lands as the sysctl's "unlimited"
/// default, and `SO_RCVBUF` clamps through an unsigned comparison against
/// `rmem_max`. Refuse it here instead, where the flag's name is attached to
/// the error, so each setting keeps one well-defined meaning (and 0 is how
/// an option is turned off).
/// `kerbside/config.py` caps the matching settings at the same value, so a
/// bad value is rejected by whichever layer the operator set it through.
pub(crate) const MAX_SOCKOPT_BYTES: u32 = i32::MAX as u32;

/// Parse a socket-option byte count, refusing anything above the signed
/// `int` that `setsockopt` takes.
pub(crate) fn sockopt_bytes(value: &str) -> Result<u32, String> {
    let parsed: u32 = value.parse().map_err(|e| format!("{e}"))?;
    if parsed > MAX_SOCKOPT_BYTES {
        return Err(format!(
            "{parsed} is above the maximum of {MAX_SOCKOPT_BYTES}: the kernel takes this \
             socket option as a signed int"
        ));
    }
    Ok(parsed)
}

#[tokio::main]
async fn main() -> Result<()> {
    // The ryll SpiceClient (and any rustls TLS) requires a process-default
    // crypto provider; install aws-lc-rs once at startup. Idempotent via
    // `let _`. See the rustls entry in Cargo.toml for why aws-lc-rs.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let args = Args::parse();

    // The contract handshake probe: the Python daemon runs the binary with
    // --contract-hash before launching it as a proxy and refuses the launch
    // unless the printed hash matches kerbside/rpc/contract.py's constant.
    // Print and exit before logging init so the output is exactly one line of
    // hex on stdout, with no tracing preamble for the daemon to parse around.
    if args.contract_hash {
        println!("{}", env!("KERBSIDE_CONTRACT_HASH"));
        return Ok(());
    }

    // Default to info, or debug when --verbose, unless RUST_LOG overrides.
    let default_level = if args.verbose { "debug" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    // tracing-subscriber enables ANSI colouring unconditionally; it does not
    // test the sink. Under the daemon the proxy inherits stdout into a log
    // file, and escape sequences land between a field name and its `=`
    // (`host_subject<esc>=<esc>value`), which breaks every downstream grep of
    // that file. Colour only when stdout -- the writer fmt() defaults to --
    // is really a terminal.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    info!(
        node_name = %args.node_name,
        vdi_address = %args.vdi_address,
        secure_port = args.secure_port,
        insecure_port = args.insecure_port,
        prometheus_port = args.prometheus_port,
        api_socket = %args.api_socket.display(),
        cert = %args.cert.display(),
        cert_key = %args.cert_key.display(),
        cacert = %args.cacert.display(),
        host_subject = %args.host_subject,
        client_notsent_lowat_bytes = args.client_notsent_lowat_bytes,
        backend_rcvbuf_bytes = args.backend_rcvbuf_bytes,
        "kerbside-proxy starting"
    );
    #[cfg(feature = "transcode")]
    if let Some(options) = transcode::Options::from_args(&args.transcode) {
        warn!(
            ?options,
            "transcoding display channels (--transcode-display or \
             --transcode-switch-after-secs): an experiment, not for production"
        );
    }

    // Shared, cheaply-cloneable state cloned into each connection task.
    let state = Arc::new(shared_state(&args));

    // Drop any stale channel rows this node left behind (e.g. from a crash or
    // an unclean restart) before accepting new connections, via the
    // ClearNodeChannels RPC. A failure here means
    // the control service (or its socket) is not reachable yet; that is not
    // fatal to starting up -- the per-connection RPCs below will surface the
    // same problem loudly and repeatedly if it persists.
    if let Err(e) = state.rpc.clear_node_channels(&args.node_name).await {
        warn!(
            node_name = %args.node_name,
            error = %e,
            "ClearNodeChannels at startup failed; continuing"
        );
    }

    // Consume the ProxyControl event stream in the background: heartbeats are
    // logged, TerminateSession cancels the session's in-flight channels via the
    // shared registry. The supervisor reopens the stream for the life of the
    // process, so the daemon not being up yet at proxy start, and a restart
    // that drops the stream later, are the same recoverable event rather than
    // the end of this node's only path to a termination.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let sessions = state.sessions.clone();
            state
                .rpc
                .run_proxy_control_forever(state.node_name.clone(), sessions)
                .await;
        });
    }

    // Kept for the graceful-drain step on shutdown (below); cloned before the
    // secure handler moves `state`.
    let drain_sessions = state.sessions.clone();

    let acceptor = tls::load_acceptor(&args.cert, &args.cert_key).with_context(|| {
        format!(
            "loading TLS cert {} / key {} for the secure SPICE listener",
            args.cert.display(),
            args.cert_key.display()
        )
    })?;

    let vdi_ip: std::net::IpAddr = args
        .vdi_address
        .parse()
        .with_context(|| format!("parsing --vdi-address {}", args.vdi_address))?;
    let secure_addr = SocketAddr::new(vdi_ip, args.secure_port);
    let insecure_addr = SocketAddr::new(vdi_ip, args.insecure_port);
    // The /metrics endpoint is unauthenticated, so it binds its OWN address
    // (--metrics-address, loopback by default) rather than the public VDI
    // interface -- do not expose it to untrusted networks (see config.py's
    // PROMETHEUS_METRICS_ADDRESS / PROMETHEUS_METRICS_PORT documentation).
    let metrics_ip: std::net::IpAddr = args
        .metrics_address
        .parse()
        .with_context(|| format!("parsing --metrics-address {}", args.metrics_address))?;
    let metrics_addr = SocketAddr::new(metrics_ip, args.prometheus_port);

    // Per accepted (TLS-terminated) connection, run the client-facing
    // handshake + authorization (and, on success, the backend handoff).
    // `run_secure` clones this handler per connection, so each spawned task
    // owns its own `Arc` clone of the shared state. Both concurrency bounds
    // live in `session.rs` with the phases they bound: admission to the
    // handshake at the top of `handle_connection`, and the session cap once
    // the control plane has authorized the connection.
    let secure_handler = move |stream: SpiceStream, peer: SocketAddr| {
        let state = state.clone();
        async move {
            session::handle_connection(state, stream, peer).await;
        }
    };

    tokio::select! {
        res = listen::run_insecure(insecure_addr) => {
            res.context("insecure SPICE listener failed")?;
        }
        res = listen::run_secure(
            secure_addr,
            acceptor,
            args.client_notsent_lowat_bytes,
            secure_handler,
        ) => {
            res.context("secure SPICE listener failed")?;
        }
        res = metrics::serve(metrics_addr) => {
            res.context("Prometheus metrics server failed")?;
        }
        () = shutdown_signal() => {
            // The `select!` returning here stops the accept loops (no new
            // connections). Terminate in-flight sessions so their relays tear
            // down cleanly (close sockets, flush audit) rather than being
            // abruptly dropped when the runtime stops, then wait for the active
            // count to reach zero within a deadline. Pairs with the daemon
            // supervisor's SIGTERM-then-SIGKILL (its deadline is longer).
            let active = metrics::active_connections();
            info!(
                active,
                drain_timeout_secs = DRAIN_TIMEOUT.as_secs(),
                "shutdown signal received; draining in-flight sessions"
            );
            drain_sessions.terminate_all();
            drain_in_flight(DRAIN_TIMEOUT).await;
        }
    }

    Ok(())
}

/// Deadline for the graceful drain on shutdown: how long to wait for in-flight
/// sessions to tear down before returning (after which the runtime drops any
/// stragglers). Sized below the daemon supervisor's SIGTERM-then-SIGKILL
/// window so the proxy exits cleanly first.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Poll the active-connection gauge until it reaches zero or `deadline`
/// elapses, so a clean shutdown waits for terminated sessions to finish
/// tearing down instead of dropping them mid-relay.
async fn drain_in_flight(deadline: Duration) {
    let start = tokio::time::Instant::now();
    loop {
        let active = metrics::active_connections();
        if active <= 0 {
            info!("all in-flight sessions drained");
            return;
        }
        if start.elapsed() >= deadline {
            warn!(
                active,
                "drain deadline reached; exiting with sessions still in flight"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Resolve once either Ctrl-C or SIGTERM is received.
///
/// `tokio::select!` in `main` races this against the listeners and the
/// metrics server; whichever finishes first cancels (drops) the others, so a
/// signal here cleanly unwinds the accept loops instead of the process being
/// killed out from under them.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(e) => {
                warn!(error = %e, "failed to install SIGTERM handler");
                // Fall back to only Ctrl-C rather than returning immediately
                // (which would make `select!` treat "can't install SIGTERM"
                // the same as "SIGTERM received").
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

/// Build the state shared by every connection task from the parsed flags.
/// The gRPC channel to the control service is lazy, so this is infallible
/// and only dials the socket on first use.
fn shared_state(args: &Args) -> session::SharedState {
    session::SharedState {
        rpc: rpc::KerbsideRpc::connect(&args.api_socket),
        node_name: args.node_name.clone(),
        sessions: Arc::new(session::SessionRegistry::default()),
        preauth: limits::PreauthLimiter::new(
            MAX_PREAUTH_CONNECTIONS,
            match args.preauth_per_address {
                0 => usize::MAX,
                limit => limit,
            },
        ),
        session_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SESSIONS)),
        backend_rcvbuf_bytes: args.backend_rcvbuf_bytes,
        #[cfg(feature = "transcode")]
        transcode: transcode::Options::from_args(&args.transcode).map(Arc::new),
    }
}

#[cfg(test)]
mod tests {
    use super::{shared_state, sockopt_bytes, Args, MAX_SOCKOPT_BYTES};
    use clap::Parser;

    /// Both socket-tuning flags default to 0 (off) and parse from the command
    /// line, and the backend value reaches `SharedState`, where each backend
    /// connection reads it. Both defaults are no-ops, so a mis-wiring would
    /// otherwise be invisible. The client value's path into `run_secure` is
    /// not covered here.
    #[tokio::test]
    async fn socket_tuning_flags_reach_shared_state() {
        let args = Args::try_parse_from(["kerbside-proxy"]).expect("defaults parse");
        assert_eq!(args.client_notsent_lowat_bytes, 0);
        assert_eq!(shared_state(&args).backend_rcvbuf_bytes, 0);

        let args = Args::try_parse_from([
            "kerbside-proxy",
            "--client-notsent-lowat-bytes",
            "131072",
            "--backend-rcvbuf-bytes",
            "212992",
        ])
        .expect("tuning flags parse");
        assert_eq!(args.client_notsent_lowat_bytes, 131_072);
        assert_eq!(shared_state(&args).backend_rcvbuf_bytes, 212_992);
    }

    /// How many connections from one address the state's limiter admits,
    /// out of `attempts`.
    fn admitted_from_one_address(args: &[&str], attempts: usize) -> usize {
        let mut argv = vec!["kerbside-proxy"];
        argv.extend_from_slice(args);
        let state = shared_state(&Args::try_parse_from(argv).expect("flags parse"));
        let peer = "192.0.2.1".parse().expect("literal address");
        let held: Vec<_> = (0..attempts)
            .filter_map(|_| state.preauth.try_admit(peer).ok())
            .collect();
        held.len()
    }

    /// 0 means "no per-address bound", which `shared_state` has to translate
    /// since the limiter itself treats 0 as "admit nothing".
    #[tokio::test]
    async fn preauth_per_address_zero_disables_the_bound() {
        // Off by default, and explicitly: only the global bound is left.
        assert_eq!(admitted_from_one_address(&[], 200), 200);
        assert_eq!(
            admitted_from_one_address(&["--preauth-per-address", "0"], 200),
            200
        );
        // A nonzero value is honoured.
        assert_eq!(
            admitted_from_one_address(&["--preauth-per-address", "5"], 200),
            5
        );
    }

    /// Both flags cap at `i32::MAX`, the bound `kerbside/config.py` validates
    /// against, so a value the daemon's config accepts is never one clap
    /// rejects. The cap is the kernel's: `setsockopt` takes both options as a
    /// signed `int`, and what a larger value would mean is per-option rather
    /// than refused, so one bound is imposed here instead.
    #[test]
    fn socket_tuning_flags_share_the_config_bound() {
        for flag in ["--client-notsent-lowat-bytes", "--backend-rcvbuf-bytes"] {
            assert!(
                Args::try_parse_from(["kerbside-proxy", flag, "2147483647"]).is_ok(),
                "{flag} rejected i32::MAX"
            );
            assert!(
                Args::try_parse_from(["kerbside-proxy", flag, "2147483648"]).is_err(),
                "{flag} accepted i32::MAX + 1"
            );
            assert!(
                Args::try_parse_from(["kerbside-proxy", flag, "-1"]).is_err(),
                "{flag} accepted a negative value"
            );
        }
        assert_eq!(MAX_SOCKOPT_BYTES, 2_147_483_647);
    }

    /// The parser itself, not the command line. `Args::try_parse_from` with
    /// `-1` is refused by clap's own lexer, before `sockopt_bytes` ever sees
    /// the string, so the end-to-end assertion above would keep passing even
    /// if the parser started accepting negatives. This is what pins that.
    #[test]
    fn sockopt_bytes_refuses_what_the_kernel_would_misread() {
        assert_eq!(sockopt_bytes("0"), Ok(0));
        assert_eq!(sockopt_bytes("2147483647"), Ok(2_147_483_647));
        assert!(sockopt_bytes("-1").is_err(), "a negative value parsed");
        assert!(sockopt_bytes("2147483648").is_err(), "i32::MAX + 1 parsed");
        assert!(
            sockopt_bytes("4294967295").is_err(),
            "the old u32 bound parsed"
        );
        assert!(sockopt_bytes("").is_err());
        assert!(sockopt_bytes("twelve").is_err());
    }

    /// The transcoder's low-water flag reaches the same `setsockopt`, so it
    /// shares the bound. It keeps its own floor of 1.
    #[cfg(feature = "transcode")]
    #[test]
    fn transcode_lowat_flag_shares_the_sockopt_bound() {
        let flag = "--transcode-notsent-lowat-bytes";
        assert!(
            Args::try_parse_from(["kerbside-proxy", flag, "2147483647"]).is_ok(),
            "{flag} rejected i32::MAX"
        );
        assert!(
            Args::try_parse_from(["kerbside-proxy", flag, "2147483648"]).is_err(),
            "{flag} accepted i32::MAX + 1"
        );
        assert!(
            Args::try_parse_from(["kerbside-proxy", flag, "0"]).is_err(),
            "{flag} accepted 0"
        );
        assert!(
            Args::try_parse_from(["kerbside-proxy", flag, "-1"]).is_err(),
            "{flag} accepted a negative value"
        );
    }

    /// The transcoder is off unless asked for, its defaults are andris's,
    /// and the ACK-window pacing flag selects that mode. Async because
    /// `shared_state` builds the gRPC client, which needs a runtime.
    #[cfg(feature = "transcode")]
    #[tokio::test]
    async fn transcode_flags_reach_shared_state() {
        use crate::transcode::PacingMode;
        use std::time::Duration;

        let args = Args::try_parse_from(["kerbside-proxy"]).expect("defaults parse");
        assert!(shared_state(&args).transcode.is_none());

        let args = Args::try_parse_from(["kerbside-proxy", "--transcode-display"])
            .expect("the transcode flag parses");
        let options = shared_state(&args).transcode.expect("transcoding is on");
        assert_eq!(options.jpeg_quality.map(|q| q.get()), Some(85));
        assert_eq!(options.lossless_delay, Duration::from_millis(500));
        assert_eq!(options.pacing, PacingMode::Socket);

        let args = Args::try_parse_from([
            "kerbside-proxy",
            "--transcode-display",
            "--transcode-jpeg-quality",
            "0",
            "--transcode-ack-window",
            "20",
        ])
        .expect("the transcode tuning flags parse");
        let options = shared_state(&args).transcode.expect("transcoding is on");
        assert_eq!(
            options.jpeg_quality, None,
            "a quality of 0 is lossless only"
        );
        assert_eq!(options.pacing, PacingMode::AckWindow(20));

        assert!(
            Args::try_parse_from(["kerbside-proxy", "--transcode-jpeg-quality", "101"]).is_err()
        );
        assert!(
            Args::try_parse_from(["kerbside-proxy", "--transcode-notsent-lowat-bytes", "0"])
                .is_err()
        );
        assert!(options.start_transcoded);
        assert_eq!(options.switch_after, None, "no switching unless asked");
    }

    /// The switch flag alone turns the transcoder's options on, starting
    /// relayed; with --transcode-display the channel starts transcoded.
    /// Async because `shared_state` builds the gRPC client, which needs a
    /// runtime.
    #[cfg(feature = "transcode")]
    #[tokio::test]
    async fn the_switch_flag_reaches_shared_state() {
        use std::time::Duration;

        let args = Args::try_parse_from(["kerbside-proxy", "--transcode-switch-after-secs", "8"])
            .expect("the switch flag parses");
        let options = shared_state(&args)
            .transcode
            .expect("switching needs the options");
        assert!(!options.start_transcoded, "it starts relayed");
        assert_eq!(options.switch_after, Some(Duration::from_secs(8)));

        let args = Args::try_parse_from([
            "kerbside-proxy",
            "--transcode-display",
            "--transcode-switch-after-secs",
            "3",
        ])
        .expect("both flags parse");
        let options = shared_state(&args).transcode.expect("transcoding is on");
        assert!(options.start_transcoded, "it starts transcoded");
        assert_eq!(options.switch_after, Some(Duration::from_secs(3)));

        let args = Args::try_parse_from(["kerbside-proxy", "--transcode-switch-after-secs", "0"])
            .expect("0 parses");
        assert!(
            shared_state(&args).transcode.is_none(),
            "0 never switches, so nothing is transcoded"
        );
    }

    /// The ACK-window and switch flags are measurement options, kept out of
    /// `--help`.
    #[cfg(feature = "transcode")]
    #[test]
    fn the_measurement_flags_are_hidden() {
        use clap::CommandFactory;
        let help = Args::command().render_long_help().to_string();
        assert!(help.contains("--transcode-display"));
        assert!(!help.contains("--transcode-ack-window"));
        assert!(!help.contains("--transcode-switch-after-secs"));
    }

    /// The contract hash build.rs embeds must be a bare lowercase-hex sha256:
    /// the daemon's handshake compares it verbatim against the Python
    /// constant, so any stray formatting would be an unconditional mismatch.
    #[test]
    fn contract_hash_is_lowercase_hex_sha256() {
        let hash = env!("KERBSIDE_CONTRACT_HASH");
        assert_eq!(hash.len(), 64, "unexpected contract hash length: {hash}");
        assert!(
            hash.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "contract hash is not lowercase hex: {hash}"
        );
    }
}
