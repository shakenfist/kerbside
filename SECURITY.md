# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately, through GitHub's
private vulnerability reporting:

<https://github.com/shakenfist/kerbside/security/advisories/new>

The same form is behind the **Report a vulnerability** button on the
repository's **Security** tab. Please do not report a vulnerability in
a public issue, pull request or discussion: those are visible to
everyone the moment they are posted.

A useful report says:

* which release, version or commit you found the problem in;
* what the problem is, and what an attacker could do with it;
* how to reproduce it, as precisely as you can;
* whether anyone else knows about it, and whether you intend to
  publish it yourself; and
* how you would like to be credited, if at all.

If you are not sure whether something is a security problem, report it
privately anyway. We would much rather close a private report than
find a vulnerability described in a public issue.

This policy covers the code in this repository. It does not cover
deployments of that code run by other people: a problem specific to
one of those belongs with whoever operates it.

## What happens next

Shaken Fist is a small project maintained by volunteers, so these are
best-effort commitments rather than guarantees. They are the ones we
work to:

* We will acknowledge your report within five business days.
* Within 14 days of the report we will tell you whether we consider it
  a vulnerability, and how severe we think it is.
* We will keep you informed while we work on a fix, and may ask you to
  help confirm that it works.
* We will develop the fix in private, then publish the fix, a release
  carrying it and a GitHub security advisory together. We request a
  CVE identifier through GitHub for each advisory we publish.
* We will credit you in the advisory, unless you ask us not to.

We follow coordinated disclosure, with a default embargo of 90 days
from the report. If a fix is ready sooner we will publish sooner. If a
fix needs longer, we will tell you before the 90 days are up and agree
a new date with you. If a vulnerability is being actively exploited,
or is already public, we may publish before the embargo ends, and will
tell you first.

If you have heard nothing after five business days, please open a
public issue saying that you have sent a private report and would like
someone to look at it. Say only that a report exists, not what it is
about.

Published advisories are listed at
<https://github.com/shakenfist/kerbside/security/advisories>.

<!-- per-repository section: begin -->
## Supported versions

| Version | Supported |
|---------|-----------|
| The latest release series, as listed on the [releases page](https://github.com/shakenfist/kerbside/releases) | Yes |
| `develop` | Yes |
| Older release series | No: please upgrade |

Fixes land on `develop` first, and ship in a release of the latest
series. The `kerbside` and `kerbside-proxy` packages are released
together, at the same version, and a fix to either ships in both.

## Scope

The protections Kerbside provides are listed in the
[security model](ARCHITECTURE.md#security-model). Defeating one of
them is a vulnerability. For example:

* reaching a console without a valid console token, with one that has
  expired, or with one minted for a different console;
* forging or replaying a Shaken Fist console token;
* getting past the authentication of the web interface or the REST
  API;
* the proxy relaying SPICE traffic that its firewall should have
  refused, or a client crashing or stalling the proxy for other
  people's sessions;
* the proxy accepting a hypervisor certificate that its source's CA,
  or the console's `host_subject`, should have rejected; and
* source credentials, SPICE tickets or tokens reaching logs, audit
  events or API responses.

These are not vulnerabilities in Kerbside:

* anything that needs root on a Kerbside host, or write access to its
  database or configuration, all of which Kerbside trusts;
* the proxy-to-hypervisor connection being plaintext when the
  hypervisor accepts plaintext, which is documented behaviour; see
  [network ports](docs/network-ports.md);
* a vulnerability in QEMU, the SPICE server, a SPICE client or a cloud
  platform Kerbside fronts, unless Kerbside's use of it is the cause.
  Please report those to that component's own project; and
* a deployment's own configuration choices, such as exposing the
  metrics port or the database to untrusted networks.
<!-- per-repository section: end -->
