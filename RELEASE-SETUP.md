# Release Infrastructure Setup

The one-time configuration behind Kerbside's release automation: the
PyPI trusted publishers, the GitHub environments, the protected tags
and the Ansible Galaxy token. None of it is repeated per release.

This file is the checklist. The reasoning, the exact forms to fill in,
and everything about running a release is in
[docs/releasing.md](docs/releasing.md), which is where the
documentation lives and where a correction belongs. What is here is a
map, so that somebody who came looking for `RELEASE-SETUP.md` by name
-- the fleet's conventional path for this -- finds it.

## What a release publishes

Four artifacts come off one `v*` tag, which is why the setup below is
longer than a single-package project's:

| Artifact | Where it goes | Published by |
|----------|---------------|--------------|
| `kerbside` sdist and wheel | PyPI | `publish-pypi` |
| `kerbside-proxy` wheels (x86_64, aarch64) | PyPI | `publish-proxy-pypi` |
| `shakenfist.kerbside` collection | Ansible Galaxy | `publish-collection` |
| Signed tag and release assets | GitHub | `sign-tag`, `github-release` |

`.github/workflows/release.yml` is the whole of the automation. The
three jobs that publish outside GitHub, and `sign-tag`, name the
`release` environment and so wait for its reviewers; `github-release`
has no reviewer and is held instead by needing `sign-tag`. Everything
with an effect outside the run is downstream of `ci-gate`, which fails
unless `functional-tests.yml` succeeded on the tagged commit.

## The checklist

Each step is a section of [docs/releasing.md](docs/releasing.md); the
work is there rather than restated here.

- [ ] **PyPI trusted publisher for `kerbside`** --
      [Prerequisites 1](docs/releasing.md#1-pypi-trusted-publisher-for-kerbside).
      Owner `shakenfist`, repository `kerbside`, workflow
      `release.yml`, environment `release`. Add it as a *pending*
      publisher if the project does not exist on PyPI yet.
- [ ] **PyPI trusted publisher for `kerbside-proxy`** --
      [Prerequisites 2](docs/releasing.md#2-pypi-trusted-publisher-for-kerbside-proxy).
      A second PyPI project, identically configured. Easy to miss: it
      is the same workflow and the same environment, so nothing else
      about it is new, and a release that forgot it fails only at the
      last job.
- [ ] **The `release` GitHub environment** --
      [Prerequisites 3](docs/releasing.md#3-the-release-github-environment).
      Required reviewers. The environment name must match what both
      trusted publishers were told.
- [ ] **Protected release tags** --
      [Prerequisites 4](docs/releasing.md#4-protected-release-tags-recommended).
      Recommended rather than required.
- [ ] **Sigstore/Rekor access** --
      [Prerequisites 5](docs/releasing.md#5-sigstorerekor-access).
      Nothing to configure; it is here so that the absence of a key to
      manage is a recorded fact rather than an omission.
- [ ] **Dev release publishing** --
      [Prerequisites 6](docs/releasing.md#6-dev-release-publishing).
      Its own environment and its own trusted publisher, because dev
      releases publish unattended on pushes to `develop` and so cannot
      share an environment that has reviewers.
- [ ] **The Ansible Galaxy token** --
      [Prerequisites 7](docs/releasing.md#7-the-ansible-galaxy-token).
      A token rather than a trusted publisher, because Galaxy has no
      trusted publisher scheme.

## Then what

- Cutting a release, and what to check before tagging:
  [Before you tag](docs/releasing.md#before-you-tag) and
  [The release process](docs/releasing.md#the-release-process).
- Verifying one that has shipped:
  [Verifying a release](docs/releasing.md#verifying-a-release).
- When a release fails:
  [Troubleshooting](docs/releasing.md#troubleshooting).
- The threat model the automation is built against:
  [Security considerations](docs/releasing.md#security-considerations).
