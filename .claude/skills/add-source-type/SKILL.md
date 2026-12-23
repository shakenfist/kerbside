---
name: add-source-type
description: Add a new cloud console source to Kerbside, from the source class through registration, tests and documentation. Use when wiring Kerbside up to a cloud platform it does not discover consoles from yet.
---

# Add New Cloud Source Type

When adding a new cloud source type to Kerbside:

1. Create a new file in `kerbside/sources/` following the pattern of
   existing sources (`shakenfist.py`, `ovirt.py`).

2. Inherit from `BaseSource` in `kerbside/sources/base.py`.

3. Implement the `__call__()` method to yield console entries as dicts
   with keys: `source`, `uuid`, `name`, `hypervisor`, `hypervisor_ip`,
   `insecure_port`, `secure_port` and `host_subject`. A driver which
   cannot name a dialable address yields empty `hypervisor_ip` and `None`
   ports (see `sources/proxmox.py`). Raise from `__call__()` when the
   source cannot be enumerated at all, so that it is marked errored and
   keeps its consoles; skip a single console that cannot be read.

4. Implement `close()` for any cleanup (API connections, temporary
   files, etc.).

5. Register the new source type in
   `kerbside/sources/__init__.py:driver_class()`, importing the driver
   inside the branch so that importing the package stays cheap. The
   scrape loop and both console ticket minting paths look drivers up
   there.

   If the platform issues a SPICE ticket per console session (as oVirt
   and Proxmox VE do) rather than a fixed password, set
   `MINTS_TICKETS = True` and implement
   `mint_console_ticket(uuid, lifetime)`, returning a `MintedTicket`
   (with a `Tunnel` if the console is reached through an HTTP CONNECT
   proxy) or raising `ConsoleTicketUnavailable` (see `sources/base.py`).
   Kerbside then mints one when a session's first channel connects;
   `docs/proxy-architecture.md` describes the flow. Bound every request
   the driver makes with a timeout, and never log a ticket, a secret or
   a connect host.

6. Decide whether the platform's consoles can be downloaded as a direct
   `.vv` file. `BaseSource.DIRECT_CONSOLES` is true by default. Set it
   false if a ticket is too short-lived to carry in a file, or the
   console can only be reached through Kerbside: the direct `.vv`
   handler then answers 409 before it reads the source's secrets or
   mints, and the consoles page omits *Direct* for those consoles.

7. Add the client library, if the platform has one that the driver needs,
   to `pyproject.toml` as an optional dependency (commented out in main
   dependencies, listed in test dependencies if testable). A driver
   which uses `requests`, as `proxmox.py` does, needs none. Update the
   client libraries table in `docs/installation.md` either way.

8. Teach the Ansible role about the type, or a deployment which uses it is
   refused:
   - add it to `TYPE_REQUIRED`, with its required fields, in
     `ansible/roles/kerbside/files/kerbside-check-sources.py`, and to
     the list of types in that file's header;
   - describe it in `ansible/roles/kerbside/meta/argument_specs.yml`;
   - add its fields and an example to `ansible/README.md`;
   - in `tools/ansible/role-test/`:
     - update the unknown-type message `test-validate.sh` asserts, which
       lists the types in alphabetical order;
     - add a source of the new type, with its own CA and its own
       invented secret, to the `multi.json` fixture. The CA and the secret
       are made in `harness.sh`, and the source in `write-vars.py`;
     - add a missing-required-fields case to case 7a in
       `test-validate.sh`, naming every field `TYPE_REQUIRED` lists for
       the type.

     The test holds both the fixture and case 7a to `TYPE_REQUIRED`,
     so skipping either stops the run with a message naming the type.
     Leaving the fixture out is how the Proxmox type shipped
     four-fifths covered (#643). Run
     `tools/ansible/ci-test-ansible-role.sh` before CI does: it is
     also the gate proving no new secret leaks into the role's output;
   - give it an entry in `kerbside_source_client_packages` and
     `kerbside_source_build_packages`, in both
     `ansible/roles/kerbside/defaults/main.yml` and the defaults
     `meta/argument_specs.yml` documents: the client libraries its driver
     imports with the site-packages directory each installs, and whatever
     they need to build. An empty list is the answer for a type whose
     driver imports none, and a type missing from either mapping is
     refused by `validate` rather than deployed without its client;
   - add cases to `kerbside/tests/unit/kerbside/test_ansible_role.py`.

9. Add tests. Unit tests mock the platform's API at the driver's
   boundary (`kerbside/tests/unit/kerbside/`); functional tests go in
   `kerbside/tests/functional/` following the pattern of
   `test_openstack.py` or `test_shakenfist.py`.

10. Document the new source type in `docs/console-sources.md`, including
    its `sources.yaml` fields, the privileges its account needs, the
    ports Kerbside must reach, and whether direct consoles are offered.
    Add the type to the lists of source types in `docs/schema.md`,
    `docs/installation.md`, `docs/network-ports.md` and the README's
    Console Sources link.

11. Update `ARCHITECTURE.md` to include the new source in the Source
    Abstraction table.

12. Run `tox -e py3` and `tox -e flake8` to verify.
