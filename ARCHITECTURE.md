# Kerbside Architecture

Kerbside is a SPICE VDI protocol proxy that provides remote console access to
VMs running in virtualization clusters (Shaken Fist, OpenStack, oVirt). It is
split into a pure-Python control plane (the REST API and the daemon) and a
Rust SPICE proxy the daemon supervises: the proxy terminates client SPICE
connections, and the control plane identifies which VM to proxy to based on
authentication tokens; traffic is relayed bidirectionally between client and
server.

## High-Level Architecture

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 60, "rankSpacing": 70}}}%%
graph TD
    browser["Web Browser / Broker<br/>(admin UI, REST, .vv exchange)"]
    client["SPICE Client<br/>(remote-viewer, ryll)"]
    prom["Prometheus"]
    kerbside["kerbside (Python)<br/>REST API + daemon"]
    db[("MariaDB<br/>(shared bus)")]
    clouds["Cloud APIs<br/>(SF, oVirt engine,<br/>Keystone/Nova)"]
    proxy["kerbside-proxy<br/>(Rust, tokio)"]
    hv["Hypervisors<br/>(Shaken Fist, OpenStack,<br/>oVirt, static)"]

    browser -->|"HTTP(S) :13002<br/>(gunicorn --bind)"| kerbside
    client -->|"TLS :5900 (all sessions)<br/>plaintext :5901<br/>(NEED_SECURED only)"| proxy
    prom -->|"HTTP :13003<br/>(loopback)"| proxy
    kerbside <-->|"SQL :3306"| db
    kerbside -->|"discovery, token<br/>validation"| clouds
    kerbside <-->|"supervises;<br/>gRPC over UDS<br/>/run/kerbside/api.sock"| proxy
    proxy -->|"plaintext port first,<br/>TLS port on NEED_SECURED<br/>(TLS via CONNECT proxy if tunnelled)"| hv
```

All ports shown are defaults. SPICE clients need **both** 5900 and
5901: the `.vv` files Kerbside generates name both `port=` and
`tls-port=`, and spice-gtk clients such as remote-viewer dial `port=`
first and rely on the `NEED_SECURED` redirect to reach TLS. See
[docs/network-ports.md](docs/network-ports.md) for every port, who
needs to reach it, and why the insecure port cannot be skipped.

## Core Components

### 1. Main Process (`main.py`)

The main entry point orchestrates the system lifecycle:

- Parses source configuration from `sources.yaml`
- Supervises the Rust `kerbside-proxy` binary as a child process
  (`kerbside/proxy_supervisor.py`; see "Proxy Layer" below)
- Hosts the control-plane gRPC service (see below) on a background
  thread over a unix domain socket
- Runs a maintenance loop every 60 seconds to:
  - Refresh console listings from configured sources
  - Reap expired authentication tokens
  - Reap expired `session_terminations` intent rows (see below)
  - Handle source configuration changes

### 2. Control-plane gRPC service (`rpc/`)

The `KerbsideProxy` gRPC service (`kerbside/rpc/kerbside.proto`,
servicer in `kerbside/rpc/servicer.py`, hosting in
`kerbside/rpc/server.py`) fronts the database operations the SPICE
proxy needs, so a separate proxy process can consult Python for
authorization and channel bookkeeping instead of accessing MariaDB
directly. Python owns the database and policy; the proxy consults this
service.

It is exposed over a filesystem-guarded unix domain socket
(`API_SOCKET_PATH`, default `/run/kerbside/api.sock`) with insecure
gRPC credentials (the peer is a trusted local process), hosted on a
`ThreadPoolExecutor` in the daemon process. Errors are signalled via
gRPC status codes.

| RPC | Maps to | Purpose |
|-----|---------|---------|
| `AuthorizeConnection` | `get_token_by_token` + `get_source` + `get_console` | Resolve a decrypted token to a hypervisor `Target`, or `Denied`; records the session and the `Channel created` audit |
| `RegisterChannel` | `record_channel_info_by_ref` | Pre-authorization channel record |
| `RecordAuditEvent` | `add_audit_event` | Write an audit event |
| `DeregisterChannel` | `remove_channel_by_ref` | Remove a channel at teardown |
| `ClearNodeChannels` | `remove_node_channels` | Clear stale channel rows at proxy startup |
| `ProxyControl` (streaming) | `get_terminations_for_node` | Daemon→proxy control channel: interleaves `Heartbeat`s with real `TerminateSession` events for sessions marked for termination that are live on this node; policy push is future work |

`ProxyControl` is deliberately **local only** — one stream between a daemon
and the single proxy it supervises on the same host, over the same UDS as
every other RPC. It is not a mechanism for reaching a proxy on another
machine (see "Session termination" below).

The `.proto` is compiled with `tox -egenprotos` (see
`tools/dev/gen-protos.sh`); generated stubs are checked in under
`kerbside/rpc/`. Channel rows are keyed by a proxy-supplied
`connection_ref` on the `proxychannels` table (which has a surrogate `id`
primary key).

### 3. Proxy Layer (`rust/kerbside-proxy/`)

The SPICE proxy is a Rust binary. It terminates client TLS, performs the
SPICE link handshake, and relays traffic as async tokio tasks (one per
connection). Rather than accessing the database directly, it consults the
control-plane gRPC service (component 2) over the unix socket for
authorization and channel/audit bookkeeping, and it reuses the ryll
`shakenfist-spice-protocol` crate for the SPICE wire format. It binds the
secure (5900) and insecure (5901) VDI ports — the insecure port issues a
`need_secured` redirect to TLS and relays nothing — and exposes its own Prometheus `/metrics`
endpoint on `--metrics-address` (default loopback, config
`PROMETHEUS_METRICS_ADDRESS`) rather than the public VDI address, since the
endpoint is unauthenticated. It is also an L0+L1 SPICE firewall (see
"Firewall" below).

**Connection flow:** accept → TLS terminate → SPICE link handshake →
`AuthorizeConnection` over the UDS (decrypt the token, resolve the
hypervisor `Target`, or `Denied`) → connect the backend leg to the
hypervisor (its plaintext port first, escalating to its TLS port only on a
`NEED_SECURED` answer when the console has one) → bidirectional framed relay, with every message checked against
the firewall policy delivered in the authorize reply.

An experimental alternative to the relay for the display channel, built
only with the `transcode` cargo feature and never in release wheels,
decodes the backend's display with ryll's renderer and re-encodes it for
the client; see
[Transcoding the display channel](docs/proxy-architecture.md#transcoding-the-display-channel-experimental).

**Supervision.** `daemon_run` (`main.py`) binds the gRPC UDS server
*first* — the proxy dials it at startup (`ClearNodeChannels`) and lazily
thereafter, so the socket must already exist — then launches
`kerbside-proxy` as a `subprocess.Popen` child via
`kerbside/proxy_supervisor.py`: `find_proxy_bin()` resolves the binary
(`KERBSIDE_PROXY_BIN` env override → an installed `kerbside-proxy` on
`PATH`, from the wheel → the in-repo dev build dir) and `build_proxy_argv()`
maps config to the proxy's CLI flags (the firewall knobs are NOT among them
— they are delivered per connection over gRPC, see below). The daemon polls
child liveness each second; on SIGTERM it forwards SIGTERM to the child with
a 15-second deadline (longer than the proxy's own 10-second drain, so the
proxy can finish draining first) before SIGKILLing it, and exits non-zero
if the child dies unexpectedly.

**Session termination drops in-flight connections.** Terminating a
session via the API drops the client's live SPICE channels, not just its
ability to make *new* connections. Because the API and proxy nodes may be
on different machines, with one session's channels spread across several
proxy nodes by a load balancer, the API cannot signal a proxy directly:
the shared MariaDB is the only bus every component can reach. So
`ConsolesTerminate`/`SessionTerminate` (`api.py`) write a
`session_terminations` intent row; each node's daemon polls for the
terminated sessions that have a live `proxychannels` row *on that node*
and pushes a `TerminateSession` event down its local `ProxyControl`
stream; and the proxy's `SessionRegistry` (`session.rs`) cancels that
session's token, which tears down every one of its channels. A late or
duplicate event is a harmless no-op, and a maintenance-loop reaper deletes
aged intent rows. That stream is the last hop of the only path, so the
proxy supervises it (`run_proxy_control_forever`) and exports whether it
is open (`kerbside_proxy_control_stream_up`): a node with no stream goes
on relaying a session the API has terminated, and nothing else about it
looks different. The design, and the simpler ones it replaced, are in
[Session termination](docs/proxy-architecture.md#session-termination-dropping-in-flight-connections).

**Graceful drain on shutdown.** On SIGTERM,
`shutdown_signal` stops the proxy's listeners from accepting new
connections, cancels every live session via the same `SessionRegistry`
(`terminate_all`), then waits up to a 10-second deadline for the active
connection count to reach zero before the process exits — sized below the
daemon's 15-second SIGTERM-to-SIGKILL window so a supervised restart drains
in-flight sessions rather than abruptly cutting them.

The relay is inspection-first: every framed SPICE message is passed through
a `Policy` (the `Policy`/`Verdict` seam) before being forwarded. That seam
is a real, **enforcing** application-level SPICE firewall, on by default.
`EnforcingPolicy` (`policy.rs`) consults:

- **L1 (message grammar)**: a compiled-in per-channel, per-direction
  message-type allowlist (`allowlist.rs`), derived from the ryll
  `shakenfist-spice-protocol` name tables unioned with the SPICE
  common-base opcodes. A disallowed type on a modeled channel (main,
  display, inputs, cursor, playback, and usbredir/port/webdav via the
  spicevmc tables) terminates the session; record/smartcard/tunnel have no
  modeled grammar, so the shipped default denies them at the channel gate;
  they get observe-only handling instead of a type-based terminate only
  when a deployment names them in `FIREWALL_PERMITTED_CHANNELS`.
- **L0 (resource limits)**: per-(channel, direction) message-size caps
  (tight on the inputs/cursor client directions, generous elsewhere, both
  below the relay's unconditional 16 MiB absolute frame guard), a
  rate/throughput ceiling (disabled by default), a 15-minute idle-read
  timeout, and client-side TCP keepalive.

**Two concurrency bounds, one either side of authorization.** Admission to
the client handshake is bounded globally and per source address
(`limits.rs`) and refuses over either bound, while the session cap is taken
once the control plane has authorized the connection and queues instead.
Splitting them keeps an unauthenticated peer from pinning the session cap by
stalling, and makes the refusals countable. See
[what a connection may hold before it is authorized](docs/proxy-architecture.md#what-a-connection-may-hold-before-it-is-authorized).

Policy is delivered per-connection over gRPC in the `AuthorizeConnection`
reply (`FirewallPolicy`, in `kerbside.proto`): Python continues to own and
tune policy (enforcement mode, permitted channels); the Rust proxy only
enforces it. A channel type the policy does not permit is denied before relay.
An `EnforcementMode::WarnOnly` mode downgrades every blocking verdict to
forward-and-log (`action=observed` in both the metric and the audit
summary) instead of terminating, so an operator can validate a
deployment's real traffic against the firewall before switching it to the
default `Enforce` mode. Verdicts are exported as the Prometheus metric
`kerbside_proxy_firewall_verdicts_total{channel,direction,rule,action}` and
coalesced into a single audit event per connection (never one per
message). L2 body validation, session recording, and L3 rewriting remain
future work.

### 4. API Layer (`api.py`)

Flask-based REST API with JWT authentication: a Keystone login, or a
single local administrator account for deployments without Keystone
(see [Logging in](docs/configuration.md#logging-in)).

**Key Endpoints:**

| Endpoint | Purpose |
|----------|---------|
| `POST /auth` | Authentication (the local administrator, or Keystone) |
| `GET /source` | List configured sources |
| `GET /console` | List all discovered consoles |
| `GET /console/direct/<source>/<uuid>/console.vv` | Generate a direct-connection virt-viewer config, bypassing the proxy; administrators only (`KEYSTONE_ADMIN_GROUP`, or the local administrator); Bearer token only |
| `POST /console/direct/<source>/<uuid>/console.vv` | The same, for the web UI's cookie session with its CSRF header |
| `GET /console/proxy/<source>/<uuid>/console.vv` | Generate a proxied virt-viewer config, minting a console token; Bearer token only |
| `POST /console/proxy/<source>/<uuid>/console.vv` | The same, for the web UI's cookie session with its CSRF header |
| `POST /console/<source>/<uuid>/terminate` | Terminate every session for a console |
| `GET /nova-console.vv` | Exchange a Nova spice-direct console token (validated against Nova) for a console token and virt-viewer config |
| `GET /sf-console.vv?token=<jwt>` | Exchange a Shaken Fist Ed25519 JWT (verified offline) for a console token and virt-viewer config |
| `GET /session` | List active proxy sessions |
| `POST /session/<id>/terminate` | Kill specific session |

### 5. SPICE Protocol Handling

SPICE wire-format parsing lives in the Rust proxy, which reuses the ryll
`shakenfist-spice-protocol` crate (an exact crates.io pin in
`rust/kerbside-proxy/Cargo.toml`) for the link handshake, ticket
decryption, mini-header framing, and per-channel message types. The
firewall's L1 message-type grammar is derived from that crate in
`rust/kerbside-proxy/src/allowlist.rs`. See
`docs/spice/channel-protocols.md` and
`docs/spice/spice-link-protocol.md` for the protocol reference.

**Channels the proxy models:**

- `main` - Connection control
- `display` - Display updates
- `inputs` - Mouse/keyboard input
- `cursor` - Cursor updates
- `port` - Port redirection
- `playback` / `record` - Audio channels
- `usbredir` - USB redirection

### 6. Database Layer (`db.py`)

SQLAlchemy ORM with Alembic migrations. Uses MySQL/MariaDB.

**Tables:**

| Table | Purpose |
|-------|---------|
| `sources` | Cloud source configurations |
| `consoles` | Discovered VM consoles |
| `consoletokens` | Authentication tokens with expiry |
| `proxychannels` | Active proxy connections |
| `auditevents` | Activity logging |
| `sf_token_jtis` | Spent Shaken Fist token `jti`s, enforcing single-use exchange |
| `sf_token_keys` | Cached per-source Shaken Fist signing public keys for offline JWT verification |

### 7. Source Abstraction (`sources/`)

Pluggable console discovery from different cloud platforms.

**Implementations:**

| Source | File | Description |
|--------|------|-------------|
| Shaken Fist | `shakenfist.py` | Uses `shakenfist_client` library; a `system` credential scrapes the whole cluster, caches the cluster's VDI token signing keys, and pins each console's `host_subject` from the node's SPICE cert subject |
| oVirt | `ovirt.py` | Uses `ovirtsdk4` library; scrapes the engine for console addresses and pins each VM's host certificate subject, and mints a graphics-console ticket per session when its first channel connects. Kerbside dials the hypervisor directly and never reads an engine-generated `.vv`, so oVirt's own SPICE proxy is not in the path — see [docs/use-cases/ovirt.md](docs/use-cases/ovirt.md) |
| Proxmox VE | `proxmox.py` | Uses `requests` against the PVE API with a privilege-separated API token; lists running SPICE VMs, pins each node's SPICE certificate subject, and mints a ticket per session when its first channel connects. The ticket arrives with a tunnel, because Kerbside reaches the VM only through an HTTP CONNECT proxy on the API host, so its consoles are proxied only — see [docs/console-sources.md](docs/console-sources.md#proxmox-ve) |
| OpenStack | `api.py` | On-demand via Nova token validation |
| Static | `static.py` | Reads VM mapping from an inline `consoles:` list in sources.yaml; no external API calls; designed for CI and ad-hoc debugging |

The static driver stores tickets in the Console DB at enumeration time
via `db.add_console(..., ticket=...)`, and `AuthorizeConnection` and
the direct `.vv` handler read them back. Drivers that set
`MINTS_TICKETS` (oVirt and Proxmox VE) instead mint a ticket when a
session's first channel is authorized, bounded by a deadline, and
share it between the session's channels through its `consoletokens`
row (a Proxmox ticket arrives with a tunnel, and a driver which sets
`DIRECT_CONSOLES` false is refused by the direct `.vv` handler); see
[docs/console-sources.md](docs/console-sources.md#ovirt),
[docs/proxy-architecture.md](docs/proxy-architecture.md) and
[docs/schema.md](docs/schema.md). An example sources.yaml for the
static driver lives at `etc/example-static-sources.yaml`.

## Data Flow

### Console Discovery

```mermaid
graph TD
    yaml["sources.yaml"]
    parse["_parse_sources() reads YAML config"]
    inst["Source class instantiated<br/>(ShakenFistSource / oVirtSource / ...)"]
    emit["Source.__call__() yields console entries"]
    store["db.add_console() stores in database"]
    api["API returns console list to<br/>authenticated clients"]

    yaml --> parse --> inst --> emit --> store --> api
```

### Client Connection

```mermaid
graph TD
    request["Client requests virt-viewer config via API"]
    mint["consoletoken.create_token() mints a kbt_ token (42 chars, checksummed)"]
    embed["Token embedded in virt-viewer file as password"]
    connect["Client connects to proxy with encrypted password"]
    authorize["Proxy decrypts and validates the token<br/>(AuthorizeConnection over gRPC)"]
    lookup["db.get_console() retrieves hypervisor details"]
    backend["Proxy connects the backend leg to the hypervisor"]
    relay["Bidirectional proxy relay begins"]

    request --> mint --> embed --> connect --> authorize
    authorize --> lookup --> backend --> relay
```

## Configuration model

Configuration uses Pydantic settings with INI file and environment variable
support. Environment variables (prefixed `KERBSIDE_`) take priority, then the
INI file at `/etc/kerbside/kerbside.ini`, then defaults. Every setting is
documented in [docs/configuration.md](docs/configuration.md), with a complete
worked example in `etc/kerbside.conf.example`.

## Security Model

1. **Client Authentication**: JWT tokens issued after Keystone or
   local administrator validation
2. **Console Access**: Time-limited tokens (configurable expiry)
3. **Transport security**: the client-to-proxy leg is always TLS; the
   plaintext port only redirects. The proxy-to-hypervisor leg is TLS only
   when the hypervisor answers the plaintext attempt with `NEED_SECURED`
   and the console has a TLS port to escalate to
   (`rust/kerbside-proxy/src/backend.rs`); a hypervisor that accepts
   plaintext is relayed in plaintext. See
   [docs/network-ports.md](docs/network-ports.md).
4. **Certificate Validation**: the backend hypervisor certificate chain is
   validated against the source CA. When the console carries a
   `host_subject`, it is also enforced: the certificate's subject must match
   under spice-common semantics (same attribute count, types, and order;
   values compared case-insensitively with whitespace folded), substituting
   for hostname verification. A source with `require_host_subject: true`
   refuses any console with no subject to pin against. See
   [docs/proxy-architecture.md](docs/proxy-architecture.md#backend-host-subject-pinning).
5. **Offline Shaken Fist token verification**: Shaken Fist consoles are
   accessed by exchanging a short-lived Ed25519-signed JWT at
   `/sf-console.vv`. Kerbside verifies the signature, `aud`, and `exp`
   entirely offline against per-source signing keys cached in
   `sf_token_keys` — it never calls the cloud on the exchange path (only a
   single refetch on an unknown key id, to tolerate rotation). Single use is
   enforced by recording each token's `jti` in `sf_token_jtis`, so a replayed
   token is rejected.
6. **Audit Logging**: All console access events recorded

## Monitoring

The Rust proxy exports Prometheus metrics on a configurable port (default
13003), bound to `--metrics-address` (loopback by default). The registered
metrics are:

- `kerbside_proxy_connections_total` / `kerbside_proxy_active_connections`
- `kerbside_proxy_authorized_total` / `kerbside_proxy_denied_total`
- `kerbside_proxy_bytes_relayed_total{direction}`
- `kerbside_proxy_firewall_verdicts_total{...}`
- `kerbside_proxy_preauth_refused_total{reason}`
- `kerbside_proxy_control_stream_up` / `kerbside_proxy_control_stream_opens_total`
- `kerbside_proxy_rpc_timeouts_total{rpc}`

## Directory Structure

```
kerbside/
  main.py              # Entry point, daemon management
  proxy_supervisor.py  # Launches/supervises the Rust proxy child
  api.py               # REST API
  db.py                # Database models and queries
  config.py            # Configuration management
  consoletoken.py      # Token generation/validation
  util.py              # Shared utilities
  rpc/                 # KerbsideProxy gRPC service (.proto, generated
                       #   stubs, servicer, UDS server)
  sources/             # Cloud source implementations
  migrations/          # Alembic migration environment and scripts. Inside
                       #   the package so they ship in the wheel and
                       #   `kerbside db upgrade` works from an install.
    versions/          # Migration scripts
  api/                 # Web UI assets
    templates/         # Jinja2 templates: base.html (the sfui base; see
                       #   AGENTS.md) is extended by all five pages --
                       #   login.html, consoles.html, sessions.html,
                       #   sources.html and audit.html. It wraps the page
                       #   content in <main id="kb-content">, the morph
                       #   target every polling page's fetch cycle updates
                       #   in place.
      icons/           # Theme-following icons, inlined via
                       #   {% include 'icons/....svg' %} rather than served
                       #   as static assets -- an SVG loaded through <img>
                       #   never inherits the page's currentColor, so
                       #   following the theme requires the markup to be
                       #   part of the page.
      includes/        # Shared page fragments, e.g. the two-step terminate
                       #   confirmation included by consoles.html and
                       #   sessions.html, and poll.html, the 30-second
                       #   fetch-and-morph poll every refresh=True page
                       #   includes in place of a meta refresh.
    static/            # Web assets: sfui/ and nothing else (static/icons/
                       #   retired; see templates/icons/ above)
      sfui/            # Vendored shakenfist/sfui design system (never
                       #   edited in place; see docs/development.md)
rust/kerbside-proxy/   # The Rust SPICE proxy (binary crate)
  src/                 # listeners, TLS, handshake, backend leg, relay,
                       #   firewall (policy.rs/allowlist.rs), gRPC client
etc/                   # Configuration examples
ansible/               # The shakenfist.kerbside collection and its
                       #   kerbside role
demo/                  # Three-container compose demo: MariaDB, a
                       #   disk-less qemu SPICE target, and kerbside
                       #   running both processes. The worked example
                       #   behind docs/installation.md
tools/                 # Utility scripts (incl. run-tempest-tests)
  lib/                 # Sourced and imported by the scripts below,
                       #   so one copy is the only copy
    proxy-version.sh   # Derive and stamp the proxy wheel's version
    ryll_client.py     # Import path to the one control-socket client
    e2e.py             # Lane-driver helpers every e2e driver shares: env
                       #   file, JWT mint, log tail, ryll launch,
                       #   smoke-client run
  direct-qemu/         # Direct-QEMU CI lane glue scripts
    generate-tls.sh    # Mint ephemeral self-signed CA + proxy cert
    start-qemu.sh      # Launch a QEMU guest with SPICE + OVMF
    start-kerbside.sh  # Start gunicorn API + kerbside daemon run
    smoke-client.py    # Control-socket smoke test (hello/status/screenshot)
    lane-up.sh         # Top-level lane orchestrator
    lane-down.sh       # Best-effort lane teardown
    run-scenario.sh    # Install tempest + plugin into a venv, write
                       #   tempest.conf, run test_sextant_scenario —
                       #   last step in the direct-qemu workflow
    rebuild-sextant-qcow2.sh  # Developer tool: refresh Sextant qcow2
  sf-e2e/              # Shaken Fist end-to-end CI lane: drive a
                       #   real SF cluster + co-located kerbside
    build-wheels.sh    # Build the PR's kerbside + proxy wheels
    deploy-profile.yml.j2  # build-smoke-cluster profile: deploy the
                       #   PR's role + wheels with the SF cluster
    prepare-drivers.sh # Build ryll, write kerbside.env from the
                       #   role's configuration on the primary
    import-instance.sh # Upload Sextant, boot a UEFI+SPICE SF instance
    drive-happy-path.py    # Mint → verify → exchange → proxied session
    drive-adversarial.py   # replay/expired/aud/kid/cross-namespace
    gather-artifacts.sh    # Collect logs from the primary (no token)
  ovirt-e2e/           # oVirt end-to-end CI lane:
                       #   deploy the PR's kerbside on the runner against
                       #   a live oVirt 4.5 engine, relay a proxied
                       #   SPICE session with host_subject pinning
    gen-sources.py     # Write the type: ovirt sources.yaml (engine CA
                       #   fetched and embedded inline)
    deploy-kerbside.sh # Venv-install kerbside + proxy wheel, reuse
                       #   direct-qemu/start-kerbside.sh, wait for the
                       #   source to be healthy
    drive-console.py   # Scrape → .vv → ryll → smoke client → TLS/pinning
                       #   log oracles → live REST terminate
tests/
  fixtures/            # Committed test fixtures
    uncalibrated-sextant.qcow2  # Sextant UEFI guest image for CI
tempest-plugin/        # Kerbside Tempest plugin (separate releasable)
  kerbside_tempest_plugin/
    ryll_client.py     # Stdlib NDJSON control-socket client: the one
                       #   implementation, reached from tools/ and
                       #   loadtests/ through tools/lib/ryll_client.py
    config.py          # [kerbside] tempest options incl. scenario opts
    tests/
      api/             # OpenStack lane tests (require live cloud)
      scenario/        # Direct-qemu scenario tests (skip when
                       #   control_socket_path unset — drop-in safe)
loadtests/             # Load testing tools
  latency/             # Latency loadtest (orchestrator.py + Dockerfile)
docs/                  # Operator, developer, and protocol documentation
  spice/               # SPICE protocol reference
  deployment/          # One page per deployment mechanism
  use-cases/           # Per-cloud and topology guides
  plans/               # Point-in-time plan records, not living docs
```

## Related Documentation

For detailed SPICE protocol documentation, see the
[docs/](docs/index.md) directory:

- [Protocol Overview](docs/spice/protocol-overview.md) - SPICE protocol fundamentals
- [Channel Protocols](docs/spice/channel-protocols.md) - Per-channel message formats
- [Capabilities](docs/spice/capabilities.md) - Feature negotiation
- [Proxy Architecture](docs/proxy-architecture.md) - Internal proxy design details
- [Testing](docs/testing.md) - Every CI lane, including the direct-qemu
  lane's end-to-end [Sextant scenario test](docs/testing.md#sextant-scenario-test-direct-qemu-lane)
- [Network Ports](docs/network-ports.md) - Every port Kerbside listens on or dials, and why
- [Use Cases](docs/index.md#use-cases) - Per-cloud and topology guides
- [Deployment Options](docs/index.md#deployment-options) - One page per deployment mechanism: by hand, Ansible, Kolla-Ansible, containers
