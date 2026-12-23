//! gRPC client for the KerbsideProxy control service over a unix domain
//! socket.
//!
//! The Kerbside daemon hosts the `KerbsideProxy` service on a
//! filesystem-guarded unix socket (see `kerbside/rpc/server.py`). tonic has no
//! built-in `unix:` transport, so we build a `Channel` over a custom connector
//! that dials the socket via `tokio::net::UnixStream`. The channel is created
//! lazily so construction is infallible and the channel transparently
//! reconnects if the daemon restarts and re-binds the socket.
//!
//! `KerbsideRpc` wraps the generated stub and exposes typed async methods that
//! build the request messages, call the service, and map results/errors into
//! `anyhow::Result`. tonic clients are cheap to clone (they share the
//! underlying channel), so each method clones the stub for its call.
//!
//! Two failures of the daemon are handled here rather than left to the
//! caller, because neither announces itself. A daemon that is hung rather
//! than crashed answers nothing and closes nothing, so every unary call
//! carries its own deadline ([`RPC_TIMEOUT`]). And the `ProxyControl` stream
//! is the only way a `TerminateSession` reaches this node, so it is
//! supervised and reopened ([`KerbsideRpc::run_proxy_control_forever`])
//! rather than consumed once.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::time::Instant;
use tonic::transport::{Channel, Endpoint, Uri};
use tracing::{debug, info, warn};

use crate::metrics;
use crate::pb;
use crate::session::SessionRegistry;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tower::service_fn;

/// Deadline applied to each unary control-plane RPC except
/// `AuthorizeConnection` (see [`AUTHORIZE_TIMEOUT`]), and to the opening of
/// the `ProxyControl` stream (not to the stream's lifetime).
///
/// Per call, never on the channel: a channel-wide timeout would also bound
/// the open stream, which is meant to last the life of the process. A daemon
/// that is hung rather than crashed answers nothing, and the calling
/// connection task would otherwise wait for ever. It is longer than the
/// 10-second shutdown drain, so against a hung daemon a draining proxy's
/// teardown RPCs run out the drain rather than finishing inside it, and
/// well inside the proxy's own 30-second handshake bound, so a call that
/// reaches it has stopped making progress rather than being slow.
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Deadline for `AuthorizeConnection`, which is not a cheap call: for a
/// ticket-minting source the daemon mints under
/// `kerbside/sources/minting.py::MINT_DEADLINE` (20 seconds), and a channel
/// queued behind another's row lock can wait longer. This must stay above
/// that value plus a queued turn, or the proxy abandons mints the daemon
/// would have completed and fails sessions that would have connected.
const AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(30);

/// First delay between attempts to reopen the `ProxyControl` stream.
const CONTROL_RECONNECT_MIN: Duration = Duration::from_secs(1);

/// Longest delay between attempts to reopen the `ProxyControl` stream. A
/// node with no stream acts on no `TerminateSession`, so the ceiling is
/// deliberately low: half a minute of a terminated session still relaying is
/// the worst this costs.
const CONTROL_RECONNECT_MAX: Duration = Duration::from_secs(30);

/// How long an opened stream must last before its reconnect backoff is
/// reset. Heartbeats keep a working stream alive indefinitely, so it clears
/// this easily; a daemon that accepts the stream and immediately drops it
/// does not, and the backoff keeps growing rather than spinning one
/// reconnect and one log line per second.
const CONTROL_STREAM_HEALTHY: Duration = Duration::from_secs(60);

/// The outcome of an `AuthorizeConnection` call: either the connection was
/// denied (with a human-readable reason) or authorised with a `Target`
/// describing the upstream hypervisor plus the firewall `policy` the proxy must
/// enforce for the connection. `Target` is boxed because it is much larger than
/// the `Denied` string, keeping the enum compact.
///
/// The `policy` is built from the `firewall_policy` the daemon delivers on the
/// success path ("Python decides policy; Rust enforces it"); an older daemon
/// that omits it falls back to the enforcing [`FirewallPolicy::default`].
#[derive(Debug)]
pub enum AuthzOutcome {
    Denied(String),
    Target {
        target: Box<pb::Target>,
        policy: crate::policy::FirewallPolicy,
    },
}

/// A gRPC client for the KerbsideProxy control service over the UDS.
#[derive(Clone)]
pub struct KerbsideRpc {
    client: pb::kerbside_proxy_client::KerbsideProxyClient<Channel>,
}

/// Build a lazily-connected `Channel` that dials the given unix socket path.
///
/// The HTTP authority in the endpoint URI is a required-but-ignored
/// placeholder: the custom connector always dials `socket_path` regardless of
/// the URI it is handed. `connect_with_connector_lazy` never fails and defers
/// the first connection attempt until a request is issued, so the channel
/// reconnects on its own if the daemon restarts the socket.
fn connect_uds(socket_path: PathBuf) -> Channel {
    Endpoint::try_from("http://[::]:50051")
        .expect("static endpoint URI is valid")
        .connect_with_connector_lazy(service_fn(move |_: Uri| {
            let socket_path = socket_path.clone();
            async move {
                let stream = UnixStream::connect(socket_path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
}

/// Check a `StatusReply` and turn an application-level failure into an error.
///
/// Transport/internal failures already surface as `tonic::Status` (mapped to
/// an error by the caller); this only inspects the application-level
/// `success`/`error` fields carried by the bookkeeping RPCs.
fn check_status(reply: pb::StatusReply, what: &str) -> Result<()> {
    if reply.success {
        Ok(())
    } else {
        bail!("{what} failed: {}", reply.error)
    }
}

/// Call one unary RPC under `limit`.
///
/// `what` is the method name: it goes into the error context and, when the
/// deadline is reached, into the `rpc` label of
/// `kerbside_proxy_rpc_timeouts_total`. Dropping the call future resets the
/// HTTP/2 stream, so an abandoned call costs the daemon nothing beyond the
/// work it had already done.
async fn with_deadline<F, T>(
    what: &'static str,
    limit: Duration,
    call: F,
) -> Result<tonic::Response<T>>
where
    F: std::future::Future<Output = std::result::Result<tonic::Response<T>, tonic::Status>>,
{
    match tokio::time::timeout(limit, call).await {
        Ok(result) => result.with_context(|| format!("{what} RPC failed")),
        Err(_) => {
            metrics::inc_rpc_timeout(what);
            bail!("{what} RPC exceeded its {:?} deadline", limit)
        }
    }
}

/// Consume an open `ProxyControl` stream until it ends.
///
/// Acts on `TerminateSession` by cancelling the session in `sessions`
/// (dropping all of this node's in-flight channels for it); heartbeats are
/// logged. Returns when the server closes the stream or it errors -- both
/// are ends the caller reopens from, so neither is an error here.
async fn consume_proxy_control(
    mut stream: tonic::Streaming<pb::ProxyControlEvent>,
    node: &str,
    sessions: &SessionRegistry,
) {
    loop {
        match stream.message().await {
            Ok(Some(event)) => match event.event {
                Some(pb::proxy_control_event::Event::Heartbeat(_)) => {
                    debug!(node = %node, "ProxyControl heartbeat");
                }
                Some(pb::proxy_control_event::Event::TerminateSession(ts)) => {
                    // Cancel every in-flight channel of the session on this
                    // node. Idempotent: a session we do not host (its
                    // channels may be on other nodes behind a load balancer)
                    // is simply not found.
                    let hit = sessions.terminate(&ts.session_id);
                    info!(
                        node = %node,
                        session_id = %ts.session_id,
                        terminated = hit,
                        "ProxyControl TerminateSession event"
                    );
                }
                None => {
                    debug!(node = %node, "ProxyControl event with no payload");
                }
            },
            Ok(None) => {
                info!(node = %node, "ProxyControl stream closed by server");
                return;
            }
            Err(status) => {
                warn!(node = %node, %status, "ProxyControl stream error");
                return;
            }
        }
    }
}

/// Records the control stream as up for as long as it is held, so a cancelled
/// or panicking task clears the gauge as well as a normal return.
struct ControlStreamUp;

impl ControlStreamUp {
    fn set() -> Self {
        metrics::set_control_stream_up(true);
        Self
    }
}

impl Drop for ControlStreamUp {
    fn drop(&mut self) {
        metrics::set_control_stream_up(false);
    }
}

impl KerbsideRpc {
    /// Connect to the KerbsideProxy service on the given unix socket. This is
    /// infallible: the channel is lazy and only dials the socket on first use.
    pub fn connect(socket_path: &Path) -> Self {
        let channel = connect_uds(socket_path.to_path_buf());
        Self {
            client: pb::kerbside_proxy_client::KerbsideProxyClient::new(channel),
        }
    }

    /// AuthorizeConnection: the core authorization decision. Returns a
    /// `Target` on success or a `Denied` reason on any miss.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_connection(
        &self,
        token: &str,
        connection_ref: &str,
        client_ip: &str,
        client_port: u32,
        connection_id: u32,
        channel_type: &str,
        channel_id: u32,
    ) -> Result<AuthzOutcome> {
        let request = pb::AuthorizeConnectionRequest {
            token: token.to_string(),
            connection_ref: connection_ref.to_string(),
            client_ip: client_ip.to_string(),
            client_port,
            connection_id,
            channel_type: channel_type.to_string(),
            channel_id,
        };

        let mut client = self.client.clone();
        let reply = with_deadline(
            "AuthorizeConnection",
            AUTHORIZE_TIMEOUT,
            client.authorize_connection(request),
        )
        .await?
        .into_inner();

        // Present only on the success path; an absent policy falls back to the
        // enforcing compiled default (handles an older daemon that never sets
        // it). Taken before matching `result` since both are fields of `reply`.
        let policy = match reply.firewall_policy {
            Some(fp) => crate::policy::FirewallPolicy::from_proto(fp),
            None => crate::policy::FirewallPolicy::default(),
        };

        match reply.result {
            Some(pb::authorize_connection_reply::Result::Target(target)) => {
                Ok(AuthzOutcome::Target {
                    target: Box::new(target),
                    policy,
                })
            }
            Some(pb::authorize_connection_reply::Result::Denied(denied)) => {
                Ok(AuthzOutcome::Denied(denied.reason))
            }
            None => bail!("AuthorizeConnection reply had no result"),
        }
    }

    /// RegisterChannel: record the pre-authorization channel identity.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_channel(
        &self,
        node: &str,
        connection_ref: &str,
        client_ip: &str,
        client_port: u32,
        connection_id: u32,
        channel_type: &str,
        channel_id: u32,
    ) -> Result<()> {
        let request = pb::RegisterChannelRequest {
            node: node.to_string(),
            connection_ref: connection_ref.to_string(),
            client_ip: client_ip.to_string(),
            client_port,
            connection_id,
            channel_type: channel_type.to_string(),
            channel_id,
        };

        let mut client = self.client.clone();
        let reply = with_deadline(
            "RegisterChannel",
            RPC_TIMEOUT,
            client.register_channel(request),
        )
        .await?
        .into_inner();

        check_status(reply, "RegisterChannel")
    }

    /// RecordAuditEvent: write an audit event for this connection.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit_event(
        &self,
        source: &str,
        uuid: &str,
        session_id: &str,
        channel: &str,
        node: &str,
        connection_ref: &str,
        message: &str,
    ) -> Result<()> {
        let request = pb::AuditEventRequest {
            source: source.to_string(),
            uuid: uuid.to_string(),
            session_id: session_id.to_string(),
            channel: channel.to_string(),
            node: node.to_string(),
            connection_ref: connection_ref.to_string(),
            message: message.to_string(),
        };

        let mut client = self.client.clone();
        let reply = with_deadline(
            "RecordAuditEvent",
            RPC_TIMEOUT,
            client.record_audit_event(request),
        )
        .await?
        .into_inner();

        check_status(reply, "RecordAuditEvent")
    }

    /// DeregisterChannel: remove a channel record at teardown.
    pub async fn deregister_channel(&self, node: &str, connection_ref: &str) -> Result<()> {
        let request = pb::DeregisterChannelRequest {
            node: node.to_string(),
            connection_ref: connection_ref.to_string(),
        };

        let mut client = self.client.clone();
        let reply = with_deadline(
            "DeregisterChannel",
            RPC_TIMEOUT,
            client.deregister_channel(request),
        )
        .await?
        .into_inner();

        check_status(reply, "DeregisterChannel")
    }

    /// ClearNodeChannels: clear stale channel records for a node at startup.
    pub async fn clear_node_channels(&self, node: &str) -> Result<()> {
        let request = pb::ClearNodeChannelsRequest {
            node: node.to_string(),
        };

        let mut client = self.client.clone();
        let reply = with_deadline(
            "ClearNodeChannels",
            RPC_TIMEOUT,
            client.clear_node_channels(request),
        )
        .await?
        .into_inner();

        check_status(reply, "ClearNodeChannels")
    }

    /// ProxyControl: open the server-streaming control channel and consume it
    /// once.
    ///
    /// Returns `Err` only when the stream could not be opened. Once it is
    /// open, every way it can end -- closed by the server, or a transport
    /// error -- returns `Ok(())`, because to a supervisor they are the same
    /// event: this node is no longer being told about terminations and must
    /// reopen. [`Self::run_proxy_control_forever`] is that supervisor, and is
    /// what the proxy runs; this method is one attempt.
    pub async fn run_proxy_control(
        &self,
        node: String,
        sessions: Arc<SessionRegistry>,
    ) -> Result<()> {
        let request = pb::ProxyControlRequest { node: node.clone() };

        let mut client = self.client.clone();
        let stream = with_deadline("ProxyControl", RPC_TIMEOUT, client.proxy_control(request))
            .await?
            .into_inner();

        // From here on the stream is this node's only path to a
        // TerminateSession, so its state is exported rather than merely
        // logged: `kerbside_proxy_control_stream_up` goes to 0 the moment the
        // consumer returns, whatever ended it.
        metrics::inc_control_stream_opens();
        let _up = ControlStreamUp::set();
        info!(node = %node, "ProxyControl stream opened");

        consume_proxy_control(stream, &node, &sessions).await;
        Ok(())
    }

    /// Keep a `ProxyControl` stream open for the life of the process,
    /// reopening it whenever it ends.
    ///
    /// The stream is the only path a `TerminateSession` has to this node, so
    /// a node whose stream is down -- the daemon not up yet at proxy start,
    /// or dropped later -- relays sessions the API has terminated. The gauge
    /// is exported from the first call so that state is alertable.
    ///
    /// Never returns. Backoff doubles from [`CONTROL_RECONNECT_MIN`] to
    /// [`CONTROL_RECONNECT_MAX`] and resets once a stream has lasted
    /// [`CONTROL_STREAM_HEALTHY`].
    pub async fn run_proxy_control_forever(&self, node: String, sessions: Arc<SessionRegistry>) {
        metrics::init_control_stream_metrics();
        let mut backoff = CONTROL_RECONNECT_MIN;

        loop {
            let opened_at = Instant::now();
            let mut grow = true;
            match self.run_proxy_control(node.clone(), sessions.clone()).await {
                Ok(()) => {
                    if opened_at.elapsed() >= CONTROL_STREAM_HEALTHY {
                        backoff = CONTROL_RECONNECT_MIN;
                        grow = false;
                    }
                    info!(
                        node = %node,
                        retry_in = ?backoff,
                        "ProxyControl stream ended; reopening"
                    );
                }
                Err(e) => {
                    warn!(
                        node = %node,
                        error = %e,
                        retry_in = ?backoff,
                        "ProxyControl stream could not be opened; retrying"
                    );
                }
            }

            tokio::time::sleep(backoff).await;
            if grow {
                backoff = (backoff * 2).min(CONTROL_RECONNECT_MAX);
            }
        }
    }
}

/// The in-process mock control service, shared with other modules' tests
/// (the session handshake test drives a whole connection through it).
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{LazyLock, Mutex};

    use shakenfist_spice_protocol::ChannelType;
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::transport::Server;
    use tonic::{Request, Response, Status};

    use crate::pb::kerbside_proxy_server::{KerbsideProxy, KerbsideProxyServer};

    /// A minimal in-process implementation of the service with canned
    /// responses: a `Target` for a known token, `Denied` otherwise, and
    /// `StatusReply { success: true }` for the bookkeeping RPCs.
    ///
    /// The `Default` instance answers "good-token" with a fixed target and a
    /// WarnOnly policy permitting only main and inputs. A test that needs a
    /// reachable target or other channels overrides `target` and
    /// `permitted_channels`; `audit_messages` collects every audit event.
    #[derive(Default)]
    pub(crate) struct MockService {
        pub(crate) target: Option<pb::Target>,
        pub(crate) permitted_channels: Option<Vec<u32>>,
        pub(crate) audit_messages: Arc<Mutex<Vec<String>>>,
        /// How long `RegisterChannel` waits before answering: a daemon that
        /// is hung rather than crashed, which answers nothing and closes
        /// nothing.
        pub(crate) register_channel_hang: Option<Duration>,
        /// Delay `AuthorizeConnection` by this long before answering: a
        /// slow mint, rather than a hung daemon.
        pub(crate) authorize_delay: Option<Duration>,
        /// Opens of the `ProxyControl` stream, so a test can watch the
        /// supervisor reopen one.
        pub(crate) control_opens: Arc<AtomicUsize>,
        /// Refuse this many `ProxyControl` opens before serving a stream:
        /// the daemon that is not up yet when the proxy starts.
        pub(crate) control_open_failures: usize,
        /// Hold the `ProxyControl` stream open after its heartbeat instead of
        /// closing it, so a test can read the proxy's state while a stream is
        /// up rather than only after one has ended.
        pub(crate) hold_stream_open: bool,
    }

    #[tonic::async_trait]
    impl KerbsideProxy for MockService {
        async fn authorize_connection(
            &self,
            request: Request<pb::AuthorizeConnectionRequest>,
        ) -> std::result::Result<Response<pb::AuthorizeConnectionReply>, Status> {
            if let Some(delay) = self.authorize_delay {
                tokio::time::sleep(delay).await;
            }
            let req = request.into_inner();
            // On success, deliver a WarnOnly policy permitting only main+inputs,
            // so the client-side proto->FirewallPolicy mapping is exercised.
            let (result, firewall_policy) = if req.token == "good-token" {
                (
                    pb::authorize_connection_reply::Result::Target(
                        self.target.clone().unwrap_or_else(|| pb::Target {
                            hypervisor: "hv1".to_string(),
                            hypervisor_ip: "10.0.0.1".to_string(),
                            insecure_port: 5900,
                            secure_port: 5901,
                            ticket: "ticket".to_string(),
                            ca_cert: "ca".to_string(),
                            host_subject: "CN=hv1".to_string(),
                            source: "src".to_string(),
                            uuid: "uuid".to_string(),
                            session_id: "session".to_string(),
                            tunnel: None,
                        }),
                    ),
                    Some(pb::FirewallPolicy {
                        mode: pb::firewall_policy::Mode::WarnOnly as i32,
                        permitted_channels: self
                            .permitted_channels
                            .clone()
                            .unwrap_or_else(|| vec![1, 3]),
                    }),
                )
            } else {
                (
                    pb::authorize_connection_reply::Result::Denied(pb::Denied {
                        reason: "unknown token".to_string(),
                    }),
                    None,
                )
            };
            Ok(Response::new(pb::AuthorizeConnectionReply {
                result: Some(result),
                firewall_policy,
            }))
        }

        async fn register_channel(
            &self,
            _request: Request<pb::RegisterChannelRequest>,
        ) -> std::result::Result<Response<pb::StatusReply>, Status> {
            if let Some(hang) = self.register_channel_hang {
                tokio::time::sleep(hang).await;
            }
            Ok(Response::new(pb::StatusReply {
                success: true,
                error: String::new(),
            }))
        }

        async fn record_audit_event(
            &self,
            request: Request<pb::AuditEventRequest>,
        ) -> std::result::Result<Response<pb::StatusReply>, Status> {
            self.audit_messages
                .lock()
                .expect("audit mutex poisoned")
                .push(request.into_inner().message);
            Ok(Response::new(pb::StatusReply {
                success: true,
                error: String::new(),
            }))
        }

        async fn deregister_channel(
            &self,
            _request: Request<pb::DeregisterChannelRequest>,
        ) -> std::result::Result<Response<pb::StatusReply>, Status> {
            Ok(Response::new(pb::StatusReply {
                success: true,
                error: String::new(),
            }))
        }

        async fn clear_node_channels(
            &self,
            _request: Request<pb::ClearNodeChannelsRequest>,
        ) -> std::result::Result<Response<pb::StatusReply>, Status> {
            Ok(Response::new(pb::StatusReply {
                success: true,
                error: String::new(),
            }))
        }

        type ProxyControlStream = tokio_stream::wrappers::ReceiverStream<
            std::result::Result<pb::ProxyControlEvent, Status>,
        >;

        async fn proxy_control(
            &self,
            _request: Request<pb::ProxyControlRequest>,
        ) -> std::result::Result<Response<Self::ProxyControlStream>, Status> {
            let opens = self.control_opens.fetch_add(1, Ordering::SeqCst);
            if opens < self.control_open_failures {
                return Err(Status::unavailable("daemon not ready"));
            }
            // Emit one heartbeat and one TerminateSession, then close -- or,
            // with hold_stream_open, one heartbeat and nothing further, the
            // sender parked so the stream stays open as a working one does.
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            let hold_stream_open = self.hold_stream_open;
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(pb::ProxyControlEvent {
                        event: Some(pb::proxy_control_event::Event::Heartbeat(pb::Heartbeat {})),
                    }))
                    .await;
                if hold_stream_open {
                    std::future::pending::<()>().await;
                }
                let _ = tx
                    .send(Ok(pb::ProxyControlEvent {
                        event: Some(pb::proxy_control_event::Event::TerminateSession(
                            pb::TerminateSession {
                                session_id: "term-me".to_string(),
                            },
                        )),
                    }))
                    .await;
            });
            Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
                rx,
            )))
        }
    }

    /// Serialises the tests that read `control_stream_up` and
    /// `control_stream_opens`. Those are process-wide, and the test binary
    /// runs its tests in parallel, so without this a reading would see
    /// another test's stream rather than its own. tokio's mutex because it is
    /// held across awaits.
    static CONTROL_STREAM_METRICS: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    /// Spawn the default mock server on a unix socket and return a connected
    /// client.
    async fn spawn_mock() -> (KerbsideRpc, tempfile::TempDir) {
        spawn_mock_with(MockService::default()).await
    }

    /// Spawn `service` on a unix socket and return a connected client. The
    /// socket lives in the returned directory, so keep it alive.
    pub(crate) async fn spawn_mock_with(service: MockService) -> (KerbsideRpc, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("api.sock");

        let listener = UnixListener::bind(&socket_path).expect("bind uds");
        let incoming = UnixListenerStream::new(listener);

        tokio::spawn(async move {
            Server::builder()
                .add_service(KerbsideProxyServer::new(service))
                .serve_with_incoming(incoming)
                .await
                .expect("serve");
        });

        // The channel is lazy, so no need to wait for the server to be ready
        // before constructing the client; the first RPC will connect.
        let client = KerbsideRpc::connect(&socket_path);
        (client, dir)
    }

    #[tokio::test]
    async fn authorize_target_and_denied() {
        let (client, _dir) = spawn_mock().await;

        let outcome = client
            .authorize_connection("good-token", "ref", "1.2.3.4", 6000, 1, "main", 0)
            .await
            .expect("authorize good token");
        match outcome {
            AuthzOutcome::Target { target, policy } => {
                assert_eq!(target.hypervisor, "hv1");
                // The delivered policy (WarnOnly, permit main+inputs) must be
                // mapped onto the AuthzOutcome the session then enforces.
                assert_eq!(policy.mode, crate::policy::EnforcementMode::WarnOnly);
                assert!(policy.channel_permitted(ChannelType::Main));
                assert!(policy.channel_permitted(ChannelType::Inputs));
                assert!(!policy.channel_permitted(ChannelType::Display));
            }
            AuthzOutcome::Denied(r) => panic!("expected Target, got Denied({r})"),
        }

        let outcome = client
            .authorize_connection("bad-token", "ref", "1.2.3.4", 6000, 1, "main", 0)
            .await
            .expect("authorize bad token");
        match outcome {
            AuthzOutcome::Denied(reason) => assert_eq!(reason, "unknown token"),
            AuthzOutcome::Target { .. } => panic!("expected Denied, got Target"),
        }
    }

    #[tokio::test]
    async fn bookkeeping_rpcs_succeed() {
        let (client, _dir) = spawn_mock().await;

        client
            .register_channel("node", "ref", "1.2.3.4", 6000, 1, "main", 0)
            .await
            .expect("register_channel");
        client
            .record_audit_event("src", "uuid", "session", "main", "node", "ref", "hello")
            .await
            .expect("record_audit_event");
        client
            .deregister_channel("node", "ref")
            .await
            .expect("deregister_channel");
        client
            .clear_node_channels("node")
            .await
            .expect("clear_node_channels");
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_unary_rpc_is_abandoned_at_its_deadline() {
        // A daemon that is hung rather than crashed: the call is accepted and
        // never answered. Without a per-call deadline the caller waits for as
        // long as the daemon stays that way, holding the concurrency permit
        // taken at accept. Time is paused so the wait costs virtual seconds.
        let (client, _dir) = spawn_mock_with(MockService {
            register_channel_hang: Some(RPC_TIMEOUT * 10),
            ..MockService::default()
        })
        .await;

        let before = metrics::rpc_timeouts("RegisterChannel");
        let started = Instant::now();
        let err = client
            .register_channel("node", "ref", "1.2.3.4", 6000, 1, "main", 0)
            .await
            .expect_err("a daemon that never answers must not stall the caller");

        assert!(
            err.to_string().contains("deadline"),
            "the caller must report the deadline, got: {err}"
        );
        assert!(
            started.elapsed() < RPC_TIMEOUT * 2,
            "the call must return at its deadline, not at the daemon's convenience"
        );
        assert_eq!(
            metrics::rpc_timeouts("RegisterChannel"),
            before + 1,
            "an abandoned call must be counted, since nothing else reports it"
        );
    }

    /// A mint that outlasts `RPC_TIMEOUT` but not the daemon's own
    /// `MINT_DEADLINE` must still be waited for.
    #[tokio::test(start_paused = true)]
    async fn a_slow_authorize_is_waited_for_past_the_ordinary_deadline() {
        let (client, _dir) = spawn_mock_with(MockService {
            authorize_delay: Some(Duration::from_secs(18)),
            ..MockService::default()
        })
        .await;

        assert!(RPC_TIMEOUT < Duration::from_secs(18));
        client
            .authorize_connection("good-token", "ref", "1.2.3.4", 6000, 1, "main", 0)
            .await
            .expect("an 18-second mint is within the daemon's deadline and must succeed");
    }

    #[tokio::test]
    async fn the_control_stream_is_reopened_after_it_ends() {
        let _serialised = CONTROL_STREAM_METRICS.lock().await;
        // The mock serves two events and closes, so any open past the first
        // is the supervisor reopening a stream that ended.
        let opens = Arc::new(AtomicUsize::new(0));
        let (client, _dir) = spawn_mock_with(MockService {
            control_opens: opens.clone(),
            ..MockService::default()
        })
        .await;

        let sessions = Arc::new(crate::session::SessionRegistry::default());
        let supervisor = tokio::spawn({
            let client = client.clone();
            let sessions = sessions.clone();
            async move {
                client
                    .run_proxy_control_forever("node".to_string(), sessions)
                    .await
            }
        });

        // One CONTROL_RECONNECT_MIN between attempts, so a second open is
        // about a second away; the budget fails the test rather than hanging
        // it if the stream is never reopened.
        let reopened = tokio::time::timeout(Duration::from_secs(10), async {
            while opens.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        supervisor.abort();
        let _ = supervisor.await;

        assert!(
            reopened.is_ok(),
            "a stream that ended was never reopened, so this node would hear \
             no further TerminateSession"
        );
    }

    #[tokio::test]
    async fn the_control_stream_is_reopened_after_a_failed_open() {
        let _serialised = CONTROL_STREAM_METRICS.lock().await;
        // The daemon is not up yet when the proxy starts: the first open is
        // refused outright. A consumer that ran once left the node deaf to
        // TerminateSession for the life of the process, which is the silent
        // half of this failure -- so the proof is that a termination still
        // lands, not merely that a second open happened.
        let opens = Arc::new(AtomicUsize::new(0));
        let (client, _dir) = spawn_mock_with(MockService {
            control_opens: opens.clone(),
            control_open_failures: 1,
            ..MockService::default()
        })
        .await;

        let sessions = Arc::new(crate::session::SessionRegistry::default());
        let token = sessions.register("term-me");
        let supervisor = tokio::spawn({
            let client = client.clone();
            let sessions = sessions.clone();
            async move {
                client
                    .run_proxy_control_forever("node".to_string(), sessions)
                    .await
            }
        });

        let terminated = tokio::time::timeout(Duration::from_secs(10), token.cancelled()).await;
        supervisor.abort();
        let _ = supervisor.await;

        assert!(
            terminated.is_ok(),
            "no TerminateSession arrived, so the stream was never reopened \
             after the daemon refused the first open"
        );
        assert!(
            opens.load(Ordering::SeqCst) >= 2,
            "the supervisor must retry the open the daemon refused"
        );
    }

    #[tokio::test]
    async fn the_control_stream_series_exist_before_any_stream_opens() {
        let _serialised = CONTROL_STREAM_METRICS.lock().await;
        // A daemon that never accepts the stream.
        let (client, _dir) = spawn_mock_with(MockService {
            control_open_failures: usize::MAX,
            ..MockService::default()
        })
        .await;
        let supervisor = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .run_proxy_control_forever(
                        "node".to_string(),
                        Arc::new(crate::session::SessionRegistry::default()),
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        supervisor.abort();
        let _ = supervisor.await;

        assert_eq!(metrics::control_stream_up(), 0);
        let text = String::from_utf8(metrics::gather_text().unwrap()).unwrap();
        for series in [
            "kerbside_proxy_control_stream_up 0",
            "kerbside_proxy_control_stream_opens_total",
        ] {
            assert!(
                text.contains(series),
                "{series} missing from /metrics:\n{text}"
            );
        }
    }

    #[tokio::test]
    async fn proxy_control_consumes_stream_and_terminates_session() {
        let _serialised = CONTROL_STREAM_METRICS.lock().await;
        let (client, _dir) = spawn_mock().await;
        let opens_before = metrics::control_stream_opens();
        // A session registered here; the mock will emit TerminateSession for it.
        let sessions = Arc::new(crate::session::SessionRegistry::default());
        let token = sessions.register("term-me");
        // The mock emits a heartbeat + a TerminateSession then closes; the
        // consumer should act on the terminate and return Ok once the stream
        // ends.
        client
            .run_proxy_control("node".to_string(), sessions.clone())
            .await
            .expect("run_proxy_control");
        assert!(
            token.is_cancelled(),
            "TerminateSession must cancel the registered session"
        );
        assert_eq!(
            metrics::control_stream_opens(),
            opens_before + 1,
            "an opened stream must be counted once"
        );
        assert_eq!(
            metrics::control_stream_up(),
            0,
            "a stream that has ended must leave the gauge down, since a node \
             with no stream hears no further TerminateSession"
        );
    }

    #[tokio::test]
    async fn the_control_stream_gauge_is_up_while_a_stream_is() {
        let _serialised = CONTROL_STREAM_METRICS.lock().await;
        // A stream that stays open, as a working one does: the gauge has to
        // report it while it is up, not merely clear when it ends.
        let (client, _dir) = spawn_mock_with(MockService {
            hold_stream_open: true,
            ..MockService::default()
        })
        .await;

        let sessions = Arc::new(crate::session::SessionRegistry::default());
        let consumer = tokio::spawn({
            let client = client.clone();
            async move { client.run_proxy_control("node".to_string(), sessions).await }
        });

        let up = tokio::time::timeout(Duration::from_secs(10), async {
            while metrics::control_stream_up() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        consumer.abort();
        let _ = consumer.await;

        assert!(
            up.is_ok(),
            "an open stream must read as up, or a deployment cannot tell a \
             node that hears terminations from one that does not"
        );
    }
}
