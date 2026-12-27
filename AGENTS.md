# AI Agent Guidelines for Kerbside

Conventions and gotchas for working on Kerbside that you cannot infer
by reading the code. Everything else is documented elsewhere; this file
points you there rather than restating it.

## What Kerbside is

Kerbside is a SPICE VDI protocol proxy that enables remote console access to
VMs across multiple cloud platforms (Shaken Fist, OpenStack, oVirt, Proxmox
VE). It handles SPICE protocol negotiation, authentication, and bidirectional
traffic relay.

## Where the documentation lives

| Question | Document |
|----------|----------|
| How do the components fit together? | [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| How does the proxy work internally? | [`docs/proxy-architecture.md`](docs/proxy-architecture.md) |
| How do I build, debug and package it? | [`docs/development.md`](docs/development.md) |
| How do I cut a release, and how is the release infrastructure configured? | [`docs/releasing.md`](docs/releasing.md) |
| How do I run the tests, and what gates a PR? | [`docs/testing.md`](docs/testing.md) |
| What are the configuration settings? | [`docs/configuration.md`](docs/configuration.md) |
| How do I install and deploy it? | [`docs/installation.md`](docs/installation.md) |
| How do I run it for real: by hand, Ansible, Kolla-Ansible or containers? | [`docs/deployment/`](docs/deployment/) |
| How do I see it running, quickly? | [`demo/README.md`](demo/README.md), the compose demo |
| How is it set up in front of a specific cloud? | [`docs/use-cases/`](docs/use-cases/) |
| How do I exercise the proxy against real qemu? | [`docs/direct-qemu-harness.md`](docs/direct-qemu-harness.md) |
| What are the database tables? | [`docs/schema.md`](docs/schema.md) |
| How do console sources work? | [`docs/console-sources.md`](docs/console-sources.md) |
| How does the SPICE protocol work? | [`docs/spice/protocol-overview.md`](docs/spice/protocol-overview.md) |
| What is each script in `tools/` for, and what runs it? | [`tools/README.md`](tools/README.md) |
| How do I audit a change before pushing? | [`PUSH-AUDIT.md`](PUSH-AUDIT.md) |
| How do I review and merge a pull request from a fork? | [`MERGE-TEMPLATE.md`](MERGE-TEMPLATE.md) |

[`docs/index.md`](docs/index.md) is the full index.

A master plan's final phase runs that audit over the plan's
accumulated diff, not over the last phase alone;
[`PLAN-TEMPLATE.md`](PLAN-TEMPLATE.md) carries the convention.

## Key files to understand

| File | Purpose |
|------|---------|
| `kerbside/api.py` | REST API endpoints and web UI |
| `kerbside/db.py` | Database models (Source, Console, ConsoleToken, ProxyChannel, AuditEvent, SessionTermination) |
| `kerbside/main.py` | Daemon entry point and maintenance loop |
| `kerbside/config.py` | Pydantic-based configuration |
| `kerbside/rpc/kerbside.proto` | KerbsideProxy gRPC contract fronting the DB for the proxy |
| `kerbside/rpc/servicer.py` | gRPC servicer implementing the contract against db.py |
| `kerbside/rpc/server.py` | serve()/stop() hosting the servicer over a unix socket in the daemon |
| `kerbside/proxy_supervisor.py` | Launches and supervises the Rust proxy as the daemon's child |
| `kerbside/sources/static.py` | Static source driver for CI pipelines and ad-hoc debugging (no control plane required) |
| `rust/kerbside-proxy/` | The SPICE proxy — start here for connection handling. Builds in Docker via its Makefile |
| `rust/kerbside-proxy/src/policy.rs` | The `Policy`/`Verdict` seam and the firewall engine |
| `rust/kerbside-proxy/src/allowlist.rs` | The compiled-in L1 message-type grammar, derived from ryll's `shakenfist-spice-protocol` name tables |
| `rust/kerbside-proxy/src/limits.rs` | The pre-authorization admission bounds, global and per source address |
| `rust/kerbside-proxy/src/caps.rs` | The per-channel-type link capabilities offered to clients, and the client capabilities forwarded to backends |
| `rust/kerbside-proxy/src/session.rs` | `SessionRegistry`: the `session_id -> CancellationToken` map the relay and `ProxyControl` share |

## Common tasks

### Adding a new source type

1. Create a new file in `kerbside/sources/`
2. Inherit from `BaseSource` (see `sources/base.py`)
3. Implement `__call__()` to yield console entries
4. Register the type in `kerbside/sources/__init__.py:driver_class()`
   — the scrape loop and both minting paths look drivers up there, so
   a class that is not added is never instantiated
5. If the platform issues per-session SPICE tickets, set
   `MINTS_TICKETS = True` and implement `mint_console_ticket()` (see
   `sources/base.py` and `docs/proxy-architecture.md`)

The `add-source-type` Claude skill walks the full workflow.

### Adding a new API endpoint

1. Create a Flask-RESTful Resource class in `api.py`
2. Add the route in the `api.add_resource()` section
3. Use `@jwt_required()` decorator for authenticated endpoints
4. Return both HTML and JSON responses where appropriate

### Adding database migrations

```bash
alembic revision -m "description_of_changes"
# Edit the generated file in kerbside/migrations/versions/
alembic upgrade head
```

The `add-database-migration` Claude skill covers the model and
documentation updates that go with it.

### Changing the gRPC contract

The `KerbsideProxy` control-plane service is defined in
`kerbside/rpc/kerbside.proto`. After editing it, regenerate the
checked-in Python stubs (they are committed alongside the `.proto`):

```bash
tox -egenprotos   # runs tools/dev/gen-protos.sh (grpc_tools.protoc + import fixups)
```

Implement RPC handlers in `kerbside/rpc/servicer.py`; the server is
hosted over a unix socket by `kerbside/rpc/server.py` (started from
`daemon_run`). Keep `grpcio`/`protobuf` (runtime) and
`grpcio-tools`/`mypy-protobuf` (tox genprotos deps) pinned in lockstep
so regeneration is deterministic.

### Modifying SPICE protocol handling

SPICE wire-format parsing lives in the Rust proxy, which reuses the ryll
`shakenfist-spice-protocol` crate (an exact crates.io pin in `Cargo.toml`);
the L1 firewall grammar is in `rust/kerbside-proxy/src/allowlist.rs`.
The protocol reference is under [`docs/spice/`](docs/spice/), and the
external source of truth is
https://www.spice-space.org/spice-protocol.html.

## Things that will bite you

- **Bump `tonic`, `tonic-prost`, `tonic-prost-build` and `prost`
  together.** A runtime crate that moves without its code generator
  emits stubs that will not compile. The `tonic-prost-rust` Renovate
  group exists to keep them in one PR.

- **Never widen a firewall verdict to make traffic pass.** A non-zero
  `observed` verdict on legitimate traffic means the compiled allowlist
  or a size cap needs widening — not the verdict weakening. Validate
  with the warn-only capture in
  [`docs/direct-qemu-harness.md`](docs/direct-qemu-harness.md).

- **The demo cannot be built against a checkout from a git
  worktree.** `KERBSIDE_SOURCE=/src docker compose build kerbside`
  needs the repository's git metadata in the build context, which a
  worktree does not provide; run it from an ordinary clone. The
  default build installs the released package from PyPI and works
  anywhere. Issue #326 tracks the underlying packaging fragility.

- **Renaming a gate job blocks every merge** until the develop
  ruleset is updated to match. All five required status checks are
  gate jobs (`Can see status`, `Can enqueue`, `Can merge`,
  `Can enqueue: direct-qemu`, `Can enqueue: sf-e2e`), and adding a
  step to a gated job does not rename it. See "Gate jobs and required
  checks" in [`docs/testing.md`](docs/testing.md).

- **Merge to `develop` through the merge queue, never around it:** a
  release tag is only accepted on a commit whose queue run of
  `functional-tests.yml` passed. See
  [`docs/releasing.md`](docs/releasing.md).

- **Components on different nodes coordinate only through the shared
  database, never by direct RPC.** API and proxy nodes may be on
  different machines behind a load balancer, so the API cannot reach
  a particular proxy; the daemon-to-proxy gRPC contract is local to
  one node, over a Unix socket. Cross-node intent, such as session
  termination, is written to the database and polled by each node.
  See [`ARCHITECTURE.md`](ARCHITECTURE.md).

- **Never hand-edit between `# START_OF_INDIRECT_DEPS` and
  `# END_OF_INDIRECT_DEPS` in `pyproject.toml`.** The nightly
  `pin-indirect-dependencies.yml` job regenerates that block wholesale
  and deletes whatever it finds there. Add new direct dependencies
  *above* the start marker, preferring an exact version, and put
  anything the repository imports there as well — a pin in the
  generated block lasts only as long as some other library keeps
  requiring it. Packages that must never be pinned carry a
  `# never-pin: <name>` comment — the canonical case is pydantic-core,
  which each pydantic release exact-pins itself, and which broke every
  CI install when Renovate moved the two out of lockstep (PR #198).
  See "Dependency pinning" in
  [`docs/development.md`](docs/development.md).

- **Never edit `kerbside/api/static/sfui/` in place.** It is a verbatim
  copy of shakenfist/sfui stamped with its source commit in
  `.sfui-commit`; change canonical sfui and re-vendor, or the next sync
  silently discards the change and the consistency audit reports the
  drift. Icons that need to follow the theme must be inline
  `{% include %}`s of the SVGs under
  `kerbside/api/templates/icons/` — an SVG loaded via `<img>` cannot
  follow it, because `currentColor` resolves against the SVG's own
  isolated document. See "Vendored web assets" in
  [`docs/development.md`](docs/development.md).

- **Every inline `<script>` and `<style>` in a template carries
  `nonce="{{ csp_nonce }}"`, and inline handlers and `style`
  attributes are not available at all.** The Content-Security-Policy
  admits inline code only by that nonce, so a block without it is
  silently refused by the browser; an `onclick="..."` or a
  `style="..."` cannot be nonced and is refused outright, so delegate
  a listener from a nonced `<script>` and put the rule in a nonced
  `<style>` block or in sfui. There is no browser in CI, and a unit
  test refuses all three in its place. See "Security headers" in
  [`docs/development.md`](docs/development.md).

- **Never attach an event listener to content on a polled page.**
  Every `refresh=True` page morphs a freshly fetched `#kb-content`
  onto the live one every 30 seconds rather than reloading, so live
  nodes survive a tick and a per-node listener added after one
  accumulates a duplicate on every tick. Delegate from `#kb-content`
  or above it. See "Page polling" in
  [`docs/development.md`](docs/development.md).

- **Scope oVirt object lookups to the cluster.** The CI lane runs two
  datacenters with identically-named networks and vNIC profiles, so a
  bare name match silently picks the wrong one and fails with a 409
  only sometimes (issue #283).

- **New log-derived test oracles must strip ANSI and keep "would not
  parse" separate from "was empty".** Conflating them (issue #272)
  reported a broken parser as a security failure for two days.

- **A link out of `docs/` must be an absolute URL.** `docs/` is
  synchronised into shakenfist/shakenfist and published on
  shakenfist.com, where the tree above `docs/` does not exist, so
  `../ARCHITECTURE.md` renders correctly on GitHub and 404s on the
  site. Links that stay inside `docs/` should stay relative; they move
  with the tree and work in both renderings.

- **The credential scan runs on every change, including
  documentation-only ones.** It is the one CI job not gated on
  `check_paths`, it scans all of history rather than the diff, and it
  fails on a credential-shaped string in a code sample as readily as
  on a real key. Do not silence one by widening `.gitleaks.toml`;
  suppression has two mechanisms and picking the wrong one blinds the
  scanner to future leaks. Its allowlist holds nothing but the
  invented secrets `tools/ansible/role-test/harness.sh` plants, and
  `kerbside/tests/unit/tools/test_gitleaks_config.py` holds the two in step:
  a new fixture needs an allowlist entry in the same commit. See "The
  credential scan" in [`docs/testing.md`](docs/testing.md).

- **`REVIEWS.md` is generated; never edit it by hand.** Commits that
  add review marks must be signed, but the signing configuration
  belongs in the review account's clone rather than a development
  one — `commit.gpgsign` applies to every commit, and only the ones
  adding marks carry an attestation. Check a commit with
  `git cat-file commit <sha> | grep '^gpgsig'`, which works from any
  clone; `%G?` reads an x509 signature only where `gpg.format` is
  set, and reports `N` for a valid one everywhere else. See "Review
  tracking" in [`docs/development.md`](docs/development.md).

## Code style

- Follow PEP 8 style guidelines
- Use single quotes for strings (except docstrings)
- Use absolute imports (`from kerbside import db`), never relative ones;
  the lint gate refuses `from . import db`
- Wrap lines at 120 characters, which is what the lint gate
  enforces (`flake8 --max-line-length=120`, in
  `tools/flake8wrap.sh`). Much of the tree sits nearer 80 by
  habit; neither the gate nor this list asks you to reflow it.
- Bind `log = LOG.with_fields({...})` once, where the subject of the work
  is known, and log through it. Name objects in fields, not in the
  message text.
- Add audit events for security-sensitive operations
- Use mypy type hints
- Unit tests for what an operator runs go in
  `kerbside/tests/unit/kerbside/`; tests of `tools/`, the workflows and
  other development or CI machinery go in `kerbside/tests/unit/tools/`.
  See "Running the test suite" in [`docs/testing.md`](docs/testing.md).
- A new script in `tools/` goes in the directory for its job, uses
  `tools/lib/` rather than copying from a neighbour, and gets a row in
  [`tools/README.md`](tools/README.md); a unit test refuses one without.
  The scripts at the top level are found there by path from outside this
  repository, so do not move them.
- A source file over 1,500 lines is listed in
  `tools/source-size-baseline` with its length and may not grow more
  than 5% past it: taking one beyond that, or pushing a new file over
  the line, means editing that file in the same pull request and justifying
  it in the description. Only the languages the ratchet counts are measured, so
  YAML, Jinja and HTML are on you rather than on the tool. A comment
  block over 15 lines is ratcheted the same way but with no headroom,
  against `tools/comment-block-baseline`: lengthening or adding one fails the
  hook until its entry is raised by hand.
  `tools/source-size-ratchet.py` is a verbatim copy of
  shakenfist/development's template -- never edit it here. See "Source
  file size" in [`docs/development.md`](docs/development.md).
- No absolute path from your own machine in a tracked file: derive it,
  usually from the script's location. The `developer-paths` hook and
  `kerbside/tests/unit/tools/test_developer_paths.py` both refuse one. See
  "Paths from one machine" in
  [`docs/development.md`](docs/development.md).
- Diagrams in `docs/` are mermaid fenced blocks, not ASCII art, and
  prefer a vertical flow. See "Diagrams in the documentation" in
  [`docs/development.md`](docs/development.md) for the conventions and
  the two deliberate plain-text exceptions.

## Claude Code skills

Claude skills for common tasks are in `.claude/skills/`:

- `add-database-migration/` — creating Alembic migrations, including
  model updates and documentation.
- `add-source-type/` — adding new cloud source implementations, from
  source class through tests and docs.

## Related repositories

- **kerbside-patches** — upstream patches for OpenStack/Kolla integration
- **shakenfist** — the Shaken Fist hypervisor platform
- **shakenfist/ryll** — the Rust SPICE client (built from source by the functional lanes; the latency loadtest image installs a pinned release)
