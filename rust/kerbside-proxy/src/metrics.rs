//! Prometheus metrics: a global registry, typed metric handles, and a
//! minimal hyper 1.x `/metrics` HTTP server.
//!
//! A Rust-native registry (rather than a `prometheus_client` +
//! multiprocessing-queue exposition): every metric below is created once
//! (via [`std::sync::LazyLock`]) and
//! registered into a single process-wide [`Registry`], and [`serve`] gathers
//! from that registry on every `/metrics` scrape. Callers never touch the
//! registry directly -- they use the small helper functions at the bottom of
//! this module (`inc_connections`, `connection_guard`, `record_authorized`,
//! `record_denied`, `add_relayed_bytes`, and the `ack_window` helpers).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use prometheus::{
    CounterVec, Encoder, IntCounter, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::policy::Direction;

/// The process-wide Prometheus registry. Every metric in this module
/// registers itself here at first access; [`serve`] gathers from this
/// registry on every scrape.
static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

/// Secure SPICE sessions currently being handled, from accept through
/// teardown. Held accurate on every exit path via [`ConnectionGuard`].
static ACTIVE_CONNECTIONS: LazyLock<IntGauge> = LazyLock::new(|| {
    let gauge = IntGauge::new(
        "kerbside_proxy_active_connections",
        "Secure SPICE sessions currently being relayed",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(gauge.clone()))
        .expect("active_connections registers exactly once");
    gauge
});

/// Total secure SPICE connections accepted (TLS-terminated), whether or not
/// they were ultimately authorized.
static CONNECTIONS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "kerbside_proxy_connections_total",
        "Total secure SPICE connections accepted",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("connections_total registers exactly once");
    counter
});

/// Total connections the control service authorized (reached `Target`).
static AUTHORIZED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "kerbside_proxy_authorized_total",
        "Total connections authorized by the control service",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("authorized_total registers exactly once");
    counter
});

/// Total connections the control service denied.
static DENIED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "kerbside_proxy_denied_total",
        "Total connections denied by the control service",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("denied_total registers exactly once");
    counter
});

/// Total bytes relayed, labelled by direction
/// (`client_to_server` / `server_to_client`).
static BYTES_RELAYED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let vec = IntCounterVec::new(
        Opts::new(
            "kerbside_proxy_bytes_relayed_total",
            "Total bytes relayed between SPICE clients and hypervisors",
        ),
        &["direction"],
    )
    .expect("static metric options are valid");
    REGISTRY
        .register(Box::new(vec.clone()))
        .expect("bytes_relayed_total registers exactly once");
    vec
});

/// Total firewall verdicts, labelled by `channel`, `direction`, `rule`
/// (`disallowed_type` / `unmodeled_type`, extended by later L0 rules), and
/// `action` (`enforced` — the blocking verdict was applied — vs `observed` —
/// `WarnOnly` let it through, or the rule is intrinsically observe-only). The
/// enforced/observed split directly answers "what would `Enforce` have tripped?"
/// during a `WarnOnly` run.
static FIREWALL_VERDICTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let vec = IntCounterVec::new(
        Opts::new(
            "kerbside_proxy_firewall_verdicts_total",
            "Total firewall verdicts by channel, direction, rule, and action",
        ),
        &["channel", "direction", "rule", "action"],
    )
    .expect("static metric options are valid");
    REGISTRY
        .register(Box::new(vec.clone()))
        .expect("firewall_verdicts_total registers exactly once");
    vec
});

/// Register a counter vector labelled by `labels` in the process registry.
fn int_counter_vec(name: &str, help: &str, labels: &[&str]) -> IntCounterVec {
    let vec =
        IntCounterVec::new(Opts::new(name, help), labels).expect("static metric options are valid");
    REGISTRY
        .register(Box::new(vec.clone()))
        .expect("each metric registers exactly once");
    vec
}

/// `SET_ACK` messages seen from spice-server, by `channel` (`display` or
/// `cursor`) and `window`. spice-server uses a window of 20 messages, or 40
/// when the main channel's start-up bandwidth test judged the client's link
/// slow, so the `window` label says what that test concluded. Any other
/// value is labelled `other`, to keep the label set bounded.
static ACK_WINDOW_SET_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_ack_window_set_total",
        "SET_ACK messages relayed from the server, by channel and ACK window",
        &["channel", "window"],
    )
});

/// Server messages counted against the ACK window (every server message from
/// the first `SET_ACK` on), by `channel`.
static ACK_WINDOW_MESSAGES_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_ack_window_messages_total",
        "Server messages counted against the SPICE ACK window, by channel",
        &["channel"],
    )
});

/// Client `ACK`s that spice-server credits (their generation matches its
/// latest `SET_ACK`), by `channel`. Each credits one window of messages.
static ACK_WINDOW_ACKS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_ack_window_acks_total",
        "Client ACKs credited against the SPICE ACK window, by channel",
        &["channel"],
    )
});

/// Times the relay saw a channel's unacknowledged message count pass twice
/// its ACK window, where spice-server stops sending until an `ACK` arrives.
static ACK_WINDOW_STALLS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_ack_window_stalls_total",
        "Times a channel reached the SPICE ACK window's block threshold, by channel",
        &["channel"],
    )
});

/// Seconds channels spent at the ACK window's block threshold, by `channel`.
/// Summed over every session, and updated as each message is relayed.
static ACK_WINDOW_STALLED_SECONDS_TOTAL: LazyLock<CounterVec> = LazyLock::new(|| {
    let vec = CounterVec::new(
        Opts::new(
            "kerbside_proxy_ack_window_stalled_seconds_total",
            "Seconds channels spent at the SPICE ACK window's block threshold, by channel",
        ),
        &["channel"],
    )
    .expect("static metric options are valid");
    REGISTRY
        .register(Box::new(vec.clone()))
        .expect("ack_window_stalled_seconds_total registers exactly once");
    vec
});

/// Things the transcoding display channel met that ryll's renderer does
/// not draw, by `kind` (`draw_rop3`, `draw_stroke`, `draw_text`,
/// `draw_composite`, `offscreen_surface`, `image_type` or `stream`). Each
/// leaves a stale region on the client.
#[cfg(feature = "transcode")]
static TRANSCODE_UNSUPPORTED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_transcode_unsupported_total",
        "Backend display messages the transcoder could not draw, by kind",
        &["kind"],
    )
});

/// Whether this node's `ProxyControl` event stream to the daemon is open
/// (1) or not (0). That stream is the only path a `TerminateSession` has to
/// this proxy, so a node sitting at 0 is a node where a session the API has
/// terminated keeps relaying. It is a gauge rather than a log line because
/// the failure is otherwise silent: nothing else about the proxy changes
/// when the stream is gone. Exported from process start by
/// [`init_control_stream_metrics`].
static CONTROL_STREAM_UP: LazyLock<IntGauge> = LazyLock::new(|| {
    let gauge = IntGauge::new(
        "kerbside_proxy_control_stream_up",
        "1 while the ProxyControl event stream to the daemon is open, 0 otherwise",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(gauge.clone()))
        .expect("control_stream_up registers exactly once");
    gauge
});

/// Times the `ProxyControl` stream has been opened, reconnections included.
/// Steady state is 1 for the life of the process; a climbing count is a
/// daemon restarting or a stream flapping, which the gauge alone cannot
/// show because each reconnection returns it to 1.
static CONTROL_STREAM_OPENS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "kerbside_proxy_control_stream_opens_total",
        "Times the ProxyControl event stream has been opened, including reconnections",
    )
    .expect("static metric name/help are valid");
    REGISTRY
        .register(Box::new(counter.clone()))
        .expect("control_stream_opens_total registers exactly once");
    counter
});

/// Control-plane RPCs abandoned at their per-call deadline, by `rpc`. A
/// daemon that has crashed fails calls immediately and loudly; this counts
/// the one that is merely hung, which is the failure that would otherwise
/// hold a connection task -- and its concurrency permit -- for as long as
/// the daemon stayed that way.
static RPC_TIMEOUTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_rpc_timeouts_total",
        "Control-plane RPCs abandoned at their per-call deadline, by RPC name",
        &["rpc"],
    )
});

/// Connections refused by a concurrency bound, by `reason`: `global` or
/// `per_address` before the handshake, where the old behaviour -- queueing
/// behind connections that had proved nothing -- showed up nowhere, or
/// `session_cap` for an authorized client that waited out the handshake
/// timeout for a session permit.
static PREAUTH_REFUSED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    int_counter_vec(
        "kerbside_proxy_preauth_refused_total",
        "Connections refused by a concurrency bound, by reason: global and per_address before the handshake, session_cap after authorization",
        &["reason"],
    )
});

/// Map a relay [`Direction`] to its Prometheus label value.
fn direction_label(dir: Direction) -> &'static str {
    match dir {
        Direction::ClientToServer => "client_to_server",
        Direction::ServerToClient => "server_to_client",
    }
}

/// Increment the count of accepted secure connections.
///
/// This does not touch `active_connections`; pair it with
/// [`connection_guard`] to track the connection's lifetime.
pub fn inc_connections() {
    CONNECTIONS_TOTAL.inc();
}

/// Record an `AuthorizeConnection` outcome of `Target` (authorized).
pub fn record_authorized() {
    AUTHORIZED_TOTAL.inc();
}

/// Record an `AuthorizeConnection` outcome of `Denied`.
pub fn record_denied() {
    DENIED_TOTAL.inc();
}

/// Add `n` bytes to the relayed-bytes counter for `dir`.
pub fn add_relayed_bytes(dir: Direction, n: u64) {
    BYTES_RELAYED_TOTAL
        .with_label_values(&[direction_label(dir)])
        .inc_by(n);
}

/// Record one firewall verdict. `rule` and `action` are the stable low-
/// cardinality labels the policy engine supplies (see [`FIREWALL_VERDICTS_TOTAL`]).
pub fn record_firewall_verdict(channel: &str, dir: Direction, rule: &str, action: &str) {
    FIREWALL_VERDICTS_TOTAL
        .with_label_values(&[channel, direction_label(dir), rule, action])
        .inc();
}

/// Record a `SET_ACK` seen on `channel` with ACK window `window`.
pub fn record_ack_window_set(channel: &str, window: u32) {
    let window = match window {
        20 => "20",
        40 => "40",
        _ => "other",
    };
    ACK_WINDOW_SET_TOTAL
        .with_label_values(&[channel, window])
        .inc();
}

/// Count one server message against `channel`'s ACK window.
pub fn inc_ack_window_messages(channel: &str) {
    ACK_WINDOW_MESSAGES_TOTAL
        .with_label_values(&[channel])
        .inc();
}

/// Count one credited client `ACK` on `channel`.
pub fn inc_ack_window_acks(channel: &str) {
    ACK_WINDOW_ACKS_TOTAL.with_label_values(&[channel]).inc();
}

/// Count one arrival of `channel` at the ACK window's block threshold.
pub fn inc_ack_window_stalls(channel: &str) {
    ACK_WINDOW_STALLS_TOTAL.with_label_values(&[channel]).inc();
}

/// Add time `channel` spent at the ACK window's block threshold.
pub fn add_ack_window_stalled(channel: &str, d: Duration) {
    ACK_WINDOW_STALLED_SECONDS_TOTAL
        .with_label_values(&[channel])
        .inc_by(d.as_secs_f64());
}

/// Count one backend display message of `kind` the transcoder could not
/// draw.
#[cfg(feature = "transcode")]
pub fn inc_transcode_unsupported(kind: &str) {
    TRANSCODE_UNSUPPORTED_TOTAL.with_label_values(&[kind]).inc();
}

/// The count of `kind` so far, for tests.
#[cfg(all(feature = "transcode", test))]
pub fn transcode_unsupported(kind: &str) -> u64 {
    TRANSCODE_UNSUPPORTED_TOTAL.with_label_values(&[kind]).get()
}

/// Record whether the `ProxyControl` stream is open. Called by the stream's
/// supervisor on each open and on each end, so the gauge tracks the stream
/// and not the process.
pub fn set_control_stream_up(up: bool) {
    CONTROL_STREAM_UP.set(i64::from(up));
}

/// Make the control-stream series exist, at 0, from process start. A gauge
/// registers on first touch, and a node whose daemon was never reachable
/// would otherwise export nothing for `kerbside_proxy_control_stream_up ==
/// 0` to match.
pub fn init_control_stream_metrics() {
    CONTROL_STREAM_UP.set(0);
    LazyLock::force(&CONTROL_STREAM_OPENS_TOTAL);
}

/// Count one successful open of the `ProxyControl` stream.
pub fn inc_control_stream_opens() {
    CONTROL_STREAM_OPENS_TOTAL.inc();
}

/// Count one control-plane RPC abandoned at its deadline. `rpc` is the
/// method name, a fixed set of six: the five unary calls and the *opening* of
/// the `ProxyControl` stream, so that label counts failed opens, not drops.
pub fn inc_rpc_timeout(rpc: &str) {
    RPC_TIMEOUTS_TOTAL.with_label_values(&[rpc]).inc();
}

/// Count one connection refused by a pre-authorization bound. `reason` is
/// `global`, `per_address` or `session_cap` (the last after authorization).
pub fn inc_preauth_refused(reason: &str) {
    PREAUTH_REFUSED_TOTAL.with_label_values(&[reason]).inc();
}

/// Connections refused for `reason` so far, for tests.
#[cfg(test)]
pub fn preauth_refused(reason: &str) -> u64 {
    PREAUTH_REFUSED_TOTAL.with_label_values(&[reason]).get()
}

/// Whether the control stream is currently recorded as up, for tests.
#[cfg(test)]
pub fn control_stream_up() -> i64 {
    CONTROL_STREAM_UP.get()
}

/// Opens of the control stream so far, for tests.
#[cfg(test)]
pub fn control_stream_opens() -> u64 {
    CONTROL_STREAM_OPENS_TOTAL.get()
}

/// Deadline-abandoned calls of `rpc` so far, for tests.
#[cfg(test)]
pub fn rpc_timeouts(rpc: &str) -> u64 {
    RPC_TIMEOUTS_TOTAL.with_label_values(&[rpc]).get()
}

/// An RAII guard that increments `active_connections` on creation and
/// decrements it on drop.
///
/// Holding one of these for a connection's full lifetime (from accept to
/// teardown) keeps `active_connections` accurate on every exit path --
/// early return, panic-free error, or normal completion -- without needing a
/// matching manual `dec()` call at each of them.
pub struct ConnectionGuard {
    _private: (),
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.dec();
    }
}

/// Start tracking one active connection. Increments `active_connections`
/// immediately; the count is decremented automatically when the returned
/// guard is dropped.
pub fn connection_guard() -> ConnectionGuard {
    ACTIVE_CONNECTIONS.inc();
    ConnectionGuard { _private: () }
}

/// The current number of active (in-flight) connections. Used by the shutdown
/// drain to wait for sessions to finish tearing down.
pub fn active_connections() -> i64 {
    ACTIVE_CONNECTIONS.get()
}

/// Render the current registry in Prometheus text exposition format.
pub(crate) fn gather_text() -> Result<Vec<u8>> {
    let metric_families = REGISTRY.gather();
    let mut buffer = Vec::new();
    TextEncoder::new()
        .encode(&metric_families, &mut buffer)
        .context("encoding Prometheus metrics")?;
    Ok(buffer)
}

/// Handle one HTTP request on the metrics listener: `GET /metrics` returns
/// the Prometheus text exposition, everything else 404s. Never fails --
/// an encoding error becomes a 500 response rather than tearing down the
/// connection.
async fn handle(req: Request<Incoming>) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    if req.method() != Method::GET || req.uri().path() != "/metrics" {
        let response = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("static response is valid");
        return Ok(response);
    }

    let response = match gather_text() {
        Ok(body) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain; version=0.0.4")
            .body(Full::new(Bytes::from(body)))
            .expect("static response is valid"),
        Err(e) => {
            warn!(error = %e, "gathering Prometheus metrics failed");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .expect("static response is valid")
        }
    };
    Ok(response)
}

/// Run the `/metrics` HTTP server forever, serving the process-wide registry
/// in Prometheus text exposition format.
///
/// hyper 1.x has no built-in `Server`, so this is a plain accept loop: each
/// accepted `TcpStream` is wrapped in `hyper_util`'s `TokioIo` and served as
/// one HTTP/1.1 connection via `hyper::server::conn::http1`. Every connection
/// is spawned into its own task, so a slow or hostile scraper cannot stall
/// other scrapes; per-connection I/O errors are logged and do not stop the
/// accept loop. Only a bind failure returns an error.
///
/// SECURITY: this endpoint is unauthenticated. As with the Python proxy's
/// `start_http_server` (see `kerbside/config.py`'s `PROMETHEUS_METRICS_PORT`
/// documentation), it must not be exposed to untrusted clients -- bind it
/// only where the deployment's network policy restricts scraping to trusted
/// monitoring infrastructure.
pub async fn serve(addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding Prometheus metrics listener on {addr}"))?;
    info!(%addr, "Prometheus metrics listener bound");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!(error = %e, "metrics listener: accept failed");
                continue;
            }
        };

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            if let Err(e) = http1::Builder::new()
                .serve_connection(io, service_fn(handle))
                .await
            {
                debug!(%peer, error = %e, "metrics connection ended with an error");
            }
        });
    }
}

/// Serialises the tests that read the process-global pre-authorization
/// refusal counters, which any connection test can also increment.
#[cfg(test)]
pub static PREAUTH_METRICS: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_firewall_verdict_increments_labelled_series() {
        // Use a distinctive channel label so this series is not perturbed by
        // any other test sharing the process-wide registry.
        let series = FIREWALL_VERDICTS_TOTAL.with_label_values(&[
            "test_metric_channel",
            direction_label(Direction::ClientToServer),
            "disallowed_type",
            "enforced",
        ]);
        let before = series.get();
        record_firewall_verdict(
            "test_metric_channel",
            Direction::ClientToServer,
            "disallowed_type",
            "enforced",
        );
        assert_eq!(series.get(), before + 1);
    }

    #[test]
    fn ack_window_label_is_bounded() {
        // Only the windows spice-server uses get their own label value.
        let other = ACK_WINDOW_SET_TOTAL.with_label_values(&["test_ack_channel", "other"]);
        let twenty = ACK_WINDOW_SET_TOTAL.with_label_values(&["test_ack_channel", "20"]);
        let (other_before, twenty_before) = (other.get(), twenty.get());
        record_ack_window_set("test_ack_channel", 20);
        record_ack_window_set("test_ack_channel", 7);
        record_ack_window_set("test_ack_channel", 1_000_000);
        assert_eq!(twenty.get(), twenty_before + 1);
        assert_eq!(other.get(), other_before + 2);
    }

    #[test]
    fn ack_window_stalled_seconds_accumulate() {
        let series = ACK_WINDOW_STALLED_SECONDS_TOTAL.with_label_values(&["test_ack_channel"]);
        let before = series.get();
        add_ack_window_stalled("test_ack_channel", Duration::from_millis(250));
        assert!((series.get() - before - 0.25).abs() < 1e-9);
    }
}
