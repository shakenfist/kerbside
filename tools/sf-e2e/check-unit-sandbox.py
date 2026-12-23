#!/usr/bin/env python3
"""Check that systemd applied the sandbox Kerbside's units ask for.

kerbside/tests/unit/kerbside/test_systemd_units.py holds the sandbox directives in
the unit *text*. systemd ignores a directive it does not recognise -- a
misspelling, or one newer than the host's systemd -- with a warning in the
journal, and starts the unit anyway. The confinement then disappears while
the unit-text test still passes and docs/deployment/manual.md still says
the sandbox is what Kerbside ships.

So ask systemd. For each unit this reads the directives systemd itself
parsed (`systemctl cat`, which includes drop-ins) and compares them with
the properties systemd reports (`systemctl show`). A directive present in
the unit but absent from the properties means systemd dropped it.

Run on a host where the units are installed; the sf-e2e lane runs it on
the primary after the deploy. Reading properties needs no privileges.
Stdlib only, so the lane can run it with the host python rather than the
role's venv.
"""

# audit-allow-print: a CI check whose output is the lane's step log.

import subprocess
import sys


UNITS = ('kerbside-api.service', 'kerbside-daemon.service')

# How to compare each directive's asked-for value with the property systemd
# reports. The set must stay the one test_systemd_units.py holds the units
# to; test_sf_e2e_tools.py fails if the two drift apart.
#
#   bool      systemd normalises yes/true/1/on, so compare normalised
#   exact     a single keyword, reported verbatim ("strict")
#   tokens    a list systemd reorders and lowercases, so compare as a set.
#             An operator drop-in may widen it, so the unit's set need only
#             be contained in what systemd applied -- except the empty set,
#             which must match exactly: CapabilityBoundingSet= asks for it,
#             and a dropped directive leaves the inherited set, which is
#             not empty
#   expanded  a @set systemd expands into hundreds of syscall names, so the
#             only thing to assert is that it expanded to something
CHECKS = {
    'NoNewPrivileges': 'bool',
    'CapabilityBoundingSet': 'tokens',
    'ProtectSystem': 'exact',
    'ProtectHome': 'bool',
    'PrivateTmp': 'bool',
    'PrivateDevices': 'bool',
    'RestrictAddressFamilies': 'tokens',
    'SystemCallFilter': 'expanded',
}

_TRUE = ('yes', 'true', '1', 'on')
_FALSE = ('no', 'false', '0', 'off')


def unit_directives(text):
    """The [Service] directives of `text`, as systemd last read them.

    `systemctl cat` prints the fragment and every drop-in in the order
    systemd applies them. A scalar directive takes its last assignment;
    the list directives in CHECKS ('tokens' and 'expanded') accumulate
    across assignments, and only an empty assignment resets them.
    """
    directives = {}
    section = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            continue
        if section != 'Service' or '=' not in line:
            continue
        name, _, value = line.partition('=')
        name, value = name.strip(), value.strip()
        if CHECKS.get(name) in ('tokens', 'expanded') and value and directives.get(name):
            value = directives[name] + ' ' + value
        directives[name] = value
    return directives


def shown_properties(text):
    """The property=value pairs `systemctl show` printed."""
    properties = {}
    for line in text.splitlines():
        if '=' in line:
            name, _, value = line.partition('=')
            properties[name] = value
    return properties


def _normalise_bool(value):
    lowered = value.lower()
    if lowered in _TRUE:
        return 'yes'
    if lowered in _FALSE:
        return 'no'
    return lowered


def _tokens(value):
    return {token.lower() for token in value.split()}


def _contained(want, got):
    wanted = _tokens(want)
    return wanted <= _tokens(got) if wanted else not _tokens(got)


def mismatches(asked, applied):
    """Every checked directive `asked` for that `applied` does not show.

    Returns a list of one-line complaints, empty when systemd applied the
    lot.
    """
    found = []
    for directive, kind in CHECKS.items():
        if directive not in asked:
            found.append(f'{directive} is not in the unit at all')
            continue
        want = asked[directive]
        if directive not in applied:
            found.append(f'{directive}={want} is in the unit, but systemd '
                         f'reports no such property')
            continue
        got = applied[directive]
        if kind == 'bool':
            if _normalise_bool(want) != _normalise_bool(got):
                found.append(f'{directive}: unit asks {want}, systemd applied {got}')
        elif kind == 'exact':
            if want != got:
                found.append(f'{directive}: unit asks {want}, systemd applied {got}')
        elif kind == 'tokens':
            if not _contained(want, got):
                found.append(f'{directive}: unit asks [{want}], systemd applied [{got}]')
        elif kind == 'expanded':
            if want.startswith('@'):
                if not got.strip():
                    found.append(f'{directive}: unit asks {want}, systemd applied nothing')
            elif not _contained(want, got):
                found.append(f'{directive}: unit asks [{want}], systemd applied [{got}]')
    return found


def _run(argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def check_unit(unit):
    """Return the mismatches for one installed unit."""
    # `systemctl cat` fails for a unit that is not installed, which matters:
    # `systemctl show` answers for a unit that does not exist, with
    # defaults, and comparing defaults against defaults passes.
    try:
        text = _run(['systemctl', 'cat', unit])
    except subprocess.CalledProcessError as e:
        return [f'{unit} is not installed on this host: {e.stderr.strip()}']
    asked = unit_directives(text)
    try:
        shown = _run(['systemctl', 'show', '--property=' + ','.join(CHECKS), unit])
    except subprocess.CalledProcessError as e:
        return [f'{unit}: systemctl show failed: {e.stderr.strip()}']
    applied = shown_properties(shown)
    return mismatches(asked, applied)


def main():
    failed = {}
    for unit in UNITS:
        found = check_unit(unit)
        if found:
            failed[unit] = found
        print(f'{unit}: {"FAILED" if found else "sandbox applied"}')
        for complaint in found:
            print(f'  {complaint}')

    # The profile itself, for the step log: a number to read when a change
    # to the units is meant to tighten them. Not an assertion -- the score
    # moves with the host's systemd version.
    try:
        print(_run(['systemd-analyze', 'security', *UNITS]))
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f'systemd-analyze security did not run: {e}')

    if failed:
        print(f'{len(failed)} unit(s) are running without the sandbox they '
              f'ask for; systemd logs a warning for each directive it drops',
              file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
