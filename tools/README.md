# What is in tools/

Scripts that build, test, lint, release and measure Kerbside. Nothing here
is installed with it. Each script's own header says how it works; this page
says what each is for and what runs it.

**Adding a script?** Put it in the directory for its job, source what
[`lib/`](#lib) already does rather than copying it, and add a row here.
`kerbside/tests/unit/tools/test_tools_index.py` fails when a script has no
row, and when a row names a script which has gone. Every path in a row is
relative to `tools/`; one outside it starts `../`, since nothing holds that
column to the tree.

| Directory | What is in it |
|-----------|---------------|
| [top level](#top-level) | Scripts whose paths are fixed by something outside this repository |
| [`lib/`](#lib) | Code the other scripts share |
| [`lint/`](#lint), [`ci/`](#ci), [`audit/`](#audit) | Checks on the source, on the workflows, and before a push |
| [`dev/`](#dev), [`release/`](#release), [`nightly/`](#nightly) | Developer helpers, packaging, and the nightly lanes' tracking issues |
| [`ansible/`](#ansible) | Building and testing the ansible collection |
| [`direct-qemu/`](#direct-qemu), [`demo/`](#demo), [`kolla-e2e/`](#kolla-e2e), [`ovirt-e2e/`](#ovirt-e2e), [`proxmox-e2e/`](#proxmox-e2e), [`sf-e2e/`](#sf-e2e) | One end-to-end CI lane each, described in [`docs/testing.md`](../docs/testing.md) |
| [`quic-bench/`](#quic-bench), [`shaped-link/`](#shaped-link) | Measurement rigs, run by hand |

## Top level

**Do not move these.** `MERGE-TEMPLATE.md` runs `wave0-scan.sh`, and through it
`check-bidi.sh`, out of `develop` by path when it scans a pull request from a
fork, and sends its reader to `gitleaks-scan.sh`. shakenfist/development's consistency audit looks for
all the others by path, several being copies of its templates.

| Script | What it is for | Run by |
|--------|----------------|--------|
| `source-size-ratchet.py` | Refuses growth beyond a 5% band in long source files, and any growth in long comment blocks. A template copy: never edit it here | pre-commit, `functional-tests.yml` |
| `source-size-baseline`, `source-size-exclude` | The long files it knows about, and what it skips | read by the ratchet |
| `comment-block-baseline`, `comment-block-exclude` | The same, for comment blocks | read by the ratchet |
| `flake8wrap.sh` | flake8 over the tree, `HEAD`, or a set of ranges | `tox -eflake8`, `audit/wave1.sh` |
| `mermaid-lint.sh` | Lints the diagrams in the documentation | hand |
| `review-tracking.sh` | Stamps, prunes and reports review marks | hand |
| `ci-prune-reviews.sh` | Prunes stale review marks and commits the result | `prune-reviews.yml` |
| `pin-indirect-dependencies.sh`, `pin-indirect-dependencies-apt.sh`, `pin-indirect-dependencies-apt.txt` | Regenerates the pinned block in `pyproject.toml`, and what that needs installed | `pin-indirect-dependencies.yml` |
| `gitleaks-scan.sh` | Scans all of history for credentials, after proving it can find one | `functional-tests.yml` |
| `check-bidi.sh` | Finds bidirectional and zero-width control characters | `wave0-scan.sh` |
| `wave0-scan.sh` | Scans a contributor's commits as data, before anything of theirs runs | hand, from `MERGE-TEMPLATE.md` |

## lib/

Sourcing or importing one of these does nothing until a function is called.

| File | What it offers | Used by |
|------|----------------|---------|
| `process.sh` | Waiting for a port, socket or command while watching the process behind it; stopping a pidfile's process; launching ryll; finding OVMF | `direct-qemu/`, `demo/` |
| `ssh.sh` | The ssh options for reaching a throwaway CI guest | the lanes which use ssh |
| `github-issues.sh` | Finding, filing and commenting on a tracking issue without filing duplicates | `nightly/`, `release/` |
| `proxy-version.sh` | Deriving and stamping the `kerbside-proxy` wheel's version | `release/` |
| `e2e.py` | What the end-to-end drivers share: launching ryll, running the smoke client, minting a login and reading logs | the `drive-*.py` scripts |
| `ryll_client.py` | The ryll control socket client, loaded from the tempest plugin | `direct-qemu/smoke-client.py`, `shaped-link/capture-quality.py`, `shaped-link/keydraw-latency.py`, `../loadtests/latency/` |

## lint/

| Script | What it is for | Run by |
|--------|----------------|--------|
| `shellcheck-wrap.sh` | shellcheck over every shell script in `tools/` and `demo/` | `tox -eshellcheck` |
| `check-backend-tls-claims.py` | Refuses documentation which says the backend leg is always TLS | `functional-tests.yml` |
| `mutate-backend-tls-claims.py`, `mutate-source-size-ratchet.py` | Break those two guards on purpose, to prove their tests notice | hand, after changing one |

## ci/

| Script | What it is for | Run by |
|--------|----------------|--------|
| `check-bound-runners.py` | Holds the workflows to the rules for bound runners | the unit suite |
| `check-required-checks.sh` | Checks every required status check is still a job's name | `functional-tests.yml` |
| `check-merge-group-superseded.sh` | Says whether a merge queue run is building a base the queue has left | `functional-tests.yml` |

## audit/

The scriptable parts of [`PUSH-AUDIT.md`](../PUSH-AUDIT.md).

| Script | What it is for | Run by |
|--------|----------------|--------|
| `wave1.sh` | The lint and test gates, and the style checks which can fail an audit | hand |
| `wave2-mechanical.sh` | The searches, whose findings a person judges | hand |
| `plan-range.sh` | Works out the ranges and paths of a plan which has already merged | hand |
| `audit-scope.sh` | Sourced by the two waves: which ranges and paths they read | the two waves |
| `audit-range.sh` | Decides which commits a push audit reads, and reads them. Run directly, turns a plan's merges into an `AUDIT_RANGE`. A template copy: never edit it here | hand |
| `test-audit-range.sh` | Its tests. A template copy as well | `functional-tests.yml` |

## dev/

| Script | What it is for | Run by |
|--------|----------------|--------|
| `gen-protos.sh` | Regenerates the gRPC stubs | `tox -egenprotos` |
| `preview-templates.py` | Renders a web page for a screenshot, without a deployment | hand |

## release/

| Script | What it is for | Run by |
|--------|----------------|--------|
| `build-proxy-wheel.sh` | Builds the manylinux `kerbside-proxy` wheel | `release.yml`, `dev-proxy-wheel.yml` and the lanes |
| `stamp-proxy-version.sh` | Stamps one release version into both packages | `release.yml` |
| `stamp-dev-proxy-version.sh` | Stamps a development version matching Kerbside's own | `dev-proxy-wheel.yml`, `build-proxy-wheel.sh` |
| `verify-wheel-stamping.sh` | Checks both kinds of stamp on a real wheel | `rust.yml` |
| `check-wheel.py` | Checks a built Kerbside wheel carries everything it needs at run time | `functional-tests.yml` |
| `check-pypi-storage.py`, `file-pypi-storage-issue.sh` | Watch how much of PyPI's quota the proxy uses, and file an issue about it | `pypi-storage-check.yml` |

## nightly/

Described in [The nightly watchdog](../docs/testing.md#the-nightly-watchdog).

| Script | What it is for | Run by |
|--------|----------------|--------|
| `file-nightly-failure-issue.sh` | Files or updates one lane's tracking issue | each nightly lane |
| `run-nightly-staleness-check.sh` | Runs the check below and hands its verdict to the workflow | `nightly-watchdog.yml` |
| `check-nightly-staleness.py` | Finds lanes which have stopped running, or have recovered | `run-nightly-staleness-check.sh` |
| `file-stale-nightly-issues.sh` | Files an issue for each stopped lane | `nightly-watchdog.yml` |
| `close-nightly-failure-issues.sh`, `close-nightly-failure-issue.sh` | Close the issue of every recovered lane, one lane at a time | `nightly-watchdog.yml` |

## ansible/

| Script | What it is for | Run by |
|--------|----------------|--------|
| `build-collection.sh` | Builds the `shakenfist.kerbside` collection | `release.yml`, `ci-check-ansible-collection.sh` |
| `ci-check-ansible-collection.sh` | Lints, builds and import-checks the collection | pre-commit, `functional-tests.yml` |
| `ci-test-ansible-role.sh` | Tests the role without root; give it a name to run one part | pre-commit, `functional-tests.yml` |
| `role-test/` | That test: a `test-*.sh` for each entry point, what they share in `harness.sh`, and their checkers and fixtures | `ci-test-ansible-role.sh` |

## direct-qemu/

Kerbside in front of one real qemu on the runner. Run by
`direct-qemu-functional.yml` unless noted;
[`docs/direct-qemu-harness.md`](../docs/direct-qemu-harness.md) covers using
the harness by hand.

| Script | What it is for |
|--------|----------------|
| `lane-up.sh`, `lane-down.sh` | Bring the whole lane up, and take it down |
| `probe-runner.sh` | Reports what the runner has, and fails without `/dev/kvm` |
| `setup-mariadb.sh` | Creates the database; the oVirt and Proxmox lanes use it too |
| `generate-tls.sh` | Makes throwaway TLS material; the demo and other lanes use it too |
| `install-proxy-wheel.sh` | Builds the proxy wheel and installs it the way a deployment would |
| `start-qemu.sh`, `start-kerbside.sh`, `start-rust-proxy.sh` | Start one component each |
| `wait-for-banner.sh` | Waits for the Sextant guest to boot |
| `mock-grpc-server.py` | Stands in for the daemon, for the proxy on its own |
| `connect-proxy.py` | Stands in for Proxmox's spiceproxy |
| `qmp-client.py` | Talks to qemu's monitor |
| `smoke-client.py` | Checks a ryll session is up and drawing |
| `verify-rust-proxy.sh` | Checks the proxy on its own, with no daemon or database |
| `run-host-subject-checks.sh` | Both outcomes of host subject enforcement |
| `run-tunnel-checks.sh` | The tunnelled backend leg |
| `run-ticket-lock-test.sh` | One ticket mint per session, on MariaDB |
| `verify-terminate-live.sh` | Terminating a session drops its connection |
| `verify-ticket-rotation.sh` | Changing a guest's password leaves connected clients alone |
| `run-scenario.sh` | The Sextant scenario test, which ends the lane's guest |
| `run-loadtest.sh` | The latency load test, which gates nothing |
| `rebuild-sextant-qcow2.sh` | Rebuilds the guest image fixture; run by hand |

## demo/

The compose demo as a CI lane, run by `demo-compose.yml`. The demo itself is
in [`demo/`](../demo/README.md).

| Script | What it is for |
|--------|----------------|
| `probe-runner.sh`, `install-docker.sh` | Report what the runner has, and give it docker |
| `pair-proxy.sh` | Picks the `kerbside-proxy` the image installs |
| `lane-up.sh`, `lane-assert.sh` | Bring the demo up, and check it works |
| `redact-artifacts.sh` | Removes secrets from the logs before they are uploaded |

## kolla-e2e/

OpenStack by way of Kolla-Ansible, run by `functional-tests.yml`.

| Script | What it is for |
|--------|----------------|
| `run-tempest-tests` | Runs the chosen tempest tests against the deployment |
| `gather-kolla-logs.sh` | Collects its logs |

## ovirt-e2e/

A real oVirt engine, run by `functional-tests.yml`. Its
[README](ovirt-e2e/README.md) explains the lane.

| Script | What it is for |
|--------|----------------|
| `precache-image.py` | Fetches the base image before the lane needs it |
| `test-ovirt-console.py` | Checks oVirt's own console, without Kerbside |
| `create-ovirt-vnc-vm.py` | Makes a VM with no SPICE console, which discovery must skip |
| `dump-ovirt-host-subject.py` | Prints the hosts' certificate subjects, for diagnosis |
| `gen-sources.py`, `deploy-kerbside.sh` | Write the lane's `sources.yaml`, and deploy Kerbside on the runner |
| `drive-console.py` | Drives a session through Kerbside and checks it |
| `gather-diagnostics.sh` | Collects the engine's logs |

## proxmox-e2e/

A real Proxmox VE node, run by `proxmox-functional.yml`. Its
[README](proxmox-e2e/README.md) explains the lane.

| Script | What it is for |
|--------|----------------|
| `prepare-node.sh`, `account_commands.py` | Create Kerbside's API token with the commands the documentation gives |
| `gen-sources.py`, `deploy-kerbside.sh` | Write the lane's `sources.yaml`, and deploy Kerbside on the runner |
| `drive-console.py` | Drives a session through Kerbside and checks it |
| `check-privileges.py` | Shows each privilege the token holds is needed |

## sf-e2e/

A Shaken Fist node with Kerbside deployed by its role, run by
`sf-e2e-functional.yml`. Its [README](sf-e2e/README.md) explains the lane.

| Script | What it is for |
|--------|----------------|
| `build-wheels.sh`, `deploy-profile.yml.j2` | Build this checkout's wheels, and tell the deploy to use them |
| `prepare-drivers.sh`, `import-instance.sh` | Set the node up for the drivers, and boot the Sextant guest |
| `check-unit-sandbox.py` | Checks systemd applied the units' sandbox |
| `drive-happy-path.py`, `drive-adversarial.py` | Drive a session which must work, and requests which must be refused |
| `gather-artifacts.sh` | Collects logs and screenshots |

## quic-bench/

A Rust benchmark of QUIC against TCP for SPICE traffic. Start with its
`Makefile`; `rust.yml` builds and tests it.

## shaped-link/

Keypress-to-draw latency and picture quality over a shaped link. Start with
`run-matrix.sh`; described in
[Shaped-link latency rig](../docs/testing.md#shaped-link-latency-rig).
