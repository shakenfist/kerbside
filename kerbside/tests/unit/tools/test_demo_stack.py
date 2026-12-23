import os
import re
import uuid

import testtools


def _repo_file(*parts):
    """Return the contents of a repository file, or None outside a checkout.

    The demo stack is repository data, not package data: nothing under
    demo/ is beneath a package directory, so setuptools_scm's file
    finder does not contribute it and no wheel contains it. The tests
    walk up from __file__ for the same reason
    kerbside/tests/unit/kerbside/test_conf_example.py does.
    """
    path = os.path.dirname(os.path.abspath(__file__))
    while path != '/':
        candidate = os.path.join(path, *parts)
        if os.path.isfile(candidate):
            with open(candidate) as f:
                return f.read()
        path = os.path.dirname(path)
    return None


def _require(*parts):
    text = _repo_file(*parts)
    if text is None:
        raise testtools.TestCase.skipException(
            'no %s above %s; not running from a checkout, and the demo '
            'stack does not ship in the wheel'
            % (os.path.join(*parts), os.path.abspath(__file__)))
    return text


_NOTHING_PUBLISHED = (
    'the compose publish lines are no longer 127.0.0.1:${VAR:-default}:'
    'container, so this test reads nothing')


def _published_ports(compose):
    """The host-side variable, its default and the container port.

    Read out of the compose file rather than restated, so the other
    tests compare the files to each other: a constant here would be one
    more copy to keep in step.
    """
    found = {}
    for match in re.finditer(
            r"^\s*-\s*'127\.0\.0\.1:\$\{([A-Z_]+):-([0-9]+)\}:([0-9]+)'",
            compose, re.MULTILINE):
        found[match.group(1)] = (match.group(2), match.group(3))
    return found


class DemoStackCouplingTestCase(testtools.TestCase):
    """Values the demo repeats in two files, pinned in one place.

    The demo works only because several strings agree across files
    that are edited for unrelated reasons. Each of them is currently
    protected by a comment asking the next person to remember, which
    is the weakest kind of protection: nothing fails until someone
    starts the stack and reads a TLS or authentication error that does
    not name the cause.

    None of these can be derived from the code, so the tests compare
    the files to each other rather than to a constant written here --
    a constant would just be a third copy to keep in step.
    """

    def test_the_host_subject_matches_the_certificate_it_describes(self):
        """PROXY_HOST_SUBJECT is what the *client* checks.

        generate-tls.sh issues the proxy certificate with a fixed
        subject, and docker-compose.yml tells kerbside to advertise
        that same string in every .vv. If they drift, the certificate
        still verifies against the CA and remote-viewer still refuses
        the session, because the subject it was told to expect is not
        the one presented.
        """
        tls = _require('tools', 'direct-qemu', 'generate-tls.sh')
        compose = _require('demo', 'docker-compose.yml')

        match = re.search(
            r"-subj\s+'(/C=[^']*/CN=kerbside-ci)'", tls)
        self.assertIsNotNone(
            match,
            'generate-tls.sh no longer has a recognisable -subj for the '
            'proxy certificate; the demo pins that subject and this test '
            'can no longer tell whether they agree')

        # openssl writes /A=1/B=2, kerbside and SPICE write A=1,B=2.
        expected = match.group(1).lstrip('/').replace('/', ',')

        match = re.search(
            r'KERBSIDE_PROXY_HOST_SUBJECT:\s*\'([^\']*)\'', compose)
        self.assertIsNotNone(
            match, 'demo/docker-compose.yml no longer sets '
                   'KERBSIDE_PROXY_HOST_SUBJECT')

        self.assertEqual(
            expected, match.group(1),
            'demo/docker-compose.yml advertises a host subject that is '
            'not the one tools/direct-qemu/generate-tls.sh puts in the '
            'proxy certificate, so remote-viewer will refuse the demo '
            'session')

    def test_the_spice_ticket_matches_the_server_that_demands_it(self):
        """The ticket is a shared secret between two files.

        spice-target's qemu is started with a ticket, and
        demo/sources.yaml is what kerbside presents to the backend. A
        mismatch fails at connect time with a SPICE authentication
        error, well away from either file.
        """
        target = _require('demo', 'spice-target', 'Dockerfile')
        sources = _require('demo', 'sources.yaml')

        match = re.search(r'secret,id=spice-ticket,data=([\w-]+)', target)
        self.assertIsNotNone(
            match,
            'demo/spice-target/Dockerfile no longer passes the ticket as '
            '-object secret. Note that the inline "password=" form is not '
            'an alternative: it was removed in newer qemu and fails on '
            'qemu 10 (see tools/direct-qemu/start-qemu.sh)')

        self.assertIn(
            'ticket: "%s"' % match.group(1), sources,
            'demo/sources.yaml does not carry the ticket that '
            'demo/spice-target/Dockerfile starts qemu with, so kerbside '
            'will fail to authenticate to the SPICE server')

    def test_the_published_ports_are_settings(self):
        """An evaluator can move a port that is already taken.

        5900 is the conventional VNC port, so a desktop running a VNC
        server cannot start the demo at all unless the publish is
        settable (issue #750). The container side stays fixed: nothing
        outside reaches it.
        """
        published = _published_ports(_require('demo', 'docker-compose.yml'))

        self.assertEqual(
            {'KERBSIDE_DEMO_HOST_API_PORT': ('13002', '13002'),
             'KERBSIDE_DEMO_HOST_SPICE_TLS_PORT': ('5900', '5900'),
             'KERBSIDE_DEMO_HOST_SPICE_PLAIN_PORT': ('5901', '5901')},
            published,
            'every published port should be 127.0.0.1:${VAR:-default}, '
            'with the container side left alone')

    def test_the_advertised_spice_ports_follow_the_publish(self):
        """The .vv must name the port the host actually publishes.

        The viewer connects from the host, so a remapped publish with
        an unchanged advertisement points virt-viewer at a port nothing
        is listening on -- and the failure arrives in the viewer, a
        long way from the compose file that caused it.
        """
        compose = _require('demo', 'docker-compose.yml')
        published = _published_ports(compose)

        for setting, variable in (
                ('KERBSIDE_PUBLIC_SECURE_PORT',
                 'KERBSIDE_DEMO_HOST_SPICE_TLS_PORT'),
                ('KERBSIDE_PUBLIC_INSECURE_PORT',
                 'KERBSIDE_DEMO_HOST_SPICE_PLAIN_PORT')):
            match = re.search(
                r'^\s*%s:\s*\$\{([A-Z_]+):-([0-9]+)\}\s*$' % setting,
                compose, re.MULTILINE)
            self.assertIsNotNone(
                match, '%s should advertise the published port' % setting)
            self.assertIn(
                variable, published,
                'the compose publish no longer reads ${%s}' % variable)
            self.assertEqual(
                variable, match.group(1),
                '%s advertises %s, but the publish reads %s'
                % (setting, match.group(1), variable))
            self.assertEqual(
                published[variable][0], match.group(2),
                '%s defaults to %s while the publish defaults to %s'
                % (setting, match.group(2), published[variable][0]))

    def test_the_host_side_tooling_reads_the_same_ports(self):
        """probe-runner and lane-assert reach the demo from the host.

        Both would otherwise go on naming 13002, 5900 and 5901 after an
        evaluator or a lane moved them: the probe would clear ports the
        stack does not want and miss the collision it does, and the
        lane's login assertion would fail against nothing at all.
        """
        published = _published_ports(_require('demo', 'docker-compose.yml'))

        for parts, variables in (
                (('tools', 'demo', 'probe-runner.sh'),
                 ('KERBSIDE_DEMO_HOST_API_PORT',
                  'KERBSIDE_DEMO_HOST_SPICE_TLS_PORT',
                  'KERBSIDE_DEMO_HOST_SPICE_PLAIN_PORT')),
                (('tools', 'demo', 'lane-assert.sh'),
                 ('KERBSIDE_DEMO_HOST_API_PORT',))):
            text = _require(*parts)
            for variable in variables:
                self.assertIn(
                    variable, published,
                    'the compose publish no longer reads ${%s}' % variable)
                match = re.search(
                    r'\$\{%s:-([0-9]+)\}' % variable, text)
                self.assertIsNotNone(
                    match, '%s should read ${%s:-...}'
                    % (os.path.join(*parts), variable))
                self.assertEqual(
                    published[variable][0], match.group(1),
                    '%s defaults %s to %s, the compose publish to %s'
                    % (os.path.join(*parts), variable, match.group(1),
                       published[variable][0]))
                self.assertIsNone(
                    re.search(r'127\.0\.0\.1:%s\b' % published[variable][0],
                              text),
                    '%s still names 127.0.0.1:%s as a literal'
                    % (os.path.join(*parts), published[variable][0]))

    def test_get_console_reads_the_published_tls_port(self):
        """get-console.sh asks docker for the host port.

        The setting may live in demo/.env, which the script's shell never
        sees. The port the in-container handshake dials must be the
        container side of the publish, which is not the setting.
        """
        published = _published_ports(_require('demo', 'docker-compose.yml'))
        self.assertTrue(published, _NOTHING_PUBLISHED)
        _host_default, container_port = published[
            'KERBSIDE_DEMO_HOST_SPICE_TLS_PORT']
        text = _require('demo', 'get-console.sh')

        self.assertIn(
            'docker compose port kerbside %s' % container_port, text)

        match = re.search(r'-e PROBE_PORT=([0-9]+)', text)
        self.assertIsNotNone(match, 'get-console.sh should set PROBE_PORT')
        self.assertEqual(container_port, match.group(1))

    def test_the_readme_documents_every_port_setting(self):
        """A setting nobody is told about is not a setting.

        The README table is the only place an evaluator learns these
        settings exist.
        """
        readme = _require('demo', 'README.md')
        published = _published_ports(_require('demo', 'docker-compose.yml'))
        self.assertTrue(published, _NOTHING_PUBLISHED)

        for variable, (default, _container) in published.items():
            self.assertIn(
                '`%s`' % variable, readme,
                '%s is settable but demo/README.md does not mention it'
                % variable)
            row = re.search(
                r'^\|\s*`%s`\s*\|\s*([0-9]+)\s*\|' % variable,
                readme, re.MULTILINE)
            self.assertIsNotNone(
                row, '%s should have a row in the port table' % variable)
            self.assertEqual(
                default, row.group(1),
                'demo/README.md says %s defaults to %s, the compose file '
                'to %s' % (variable, row.group(1), default))

    def test_the_demo_console_uuid_is_a_uuid(self):
        """The static driver will not catch this; something later will.

        StaticSource treats uuid as an opaque string, so an invalid one
        works right up until anything downstream parses it properly --
        and the demo is the worst place to discover that.
        """
        sources = _require('demo', 'sources.yaml')

        match = re.search(r'^\s*- uuid:\s*"([^"]+)"', sources, re.M)
        self.assertIsNotNone(match, 'demo/sources.yaml has no console uuid')

        try:
            uuid.UUID(match.group(1))
        except ValueError:
            self.fail('demo/sources.yaml console uuid %r is not a valid '
                      'UUID' % match.group(1))

    def test_the_installation_guide_quotes_the_demo_it_documents(self):
        """The page quotes demo constants; nothing else notices if they move.

        docs/installation.md walks the reader through the demo and
        quotes its host subject and console uuid as literal output. The
        demo-compose lane's path filter includes that page precisely so
        the two cannot drift, but CI can only catch drift it can see:
        changing the subject in docker-compose.yml would keep every
        test green and silently falsify the prose.
        """
        page = _require('docs', 'installation.md')
        compose = _require('demo', 'docker-compose.yml')
        sources = _require('demo', 'sources.yaml')

        subject = re.search(
            r'KERBSIDE_PROXY_HOST_SUBJECT:\s*(.+)', compose)
        self.assertIsNotNone(
            subject,
            'demo/docker-compose.yml no longer sets '
            'KERBSIDE_PROXY_HOST_SUBJECT')
        self.assertIn(
            subject.group(1).strip().strip('"\''), page,
            'docs/installation.md quotes a host subject that '
            'demo/docker-compose.yml no longer uses, so the transcript '
            'in "Try it: the demo stack" is no longer what a reader '
            'sees')

        console = re.search(r'^\s*- uuid:\s*"([^"]+)"', sources, re.M)
        self.assertIsNotNone(console, 'demo/sources.yaml has no console uuid')
        self.assertIn(
            console.group(1), page,
            'docs/installation.md quotes a console uuid that '
            'demo/sources.yaml no longer defines')

    def test_the_lane_asks_the_entrypoint_s_own_capability_question(self):
        """The lane's expectation must follow what the entrypoint did.

        demo/entrypoint.sh generates the local administrator's password
        only when the installed kerbside carries the command that can
        hash one. Its guard is a conjunction: no hash file yet, and
        the command exists. The probe here matches the second half;
        the first only suppresses regeneration over an existing state
        volume, which a lane run never has (lane-up.sh builds fresh
        ones). lane-assert.sh asserting its own guess
        instead is what made every nightly run red from #863 to #867:
        the nightly installs a release, the release had no such
        command, and the lane called the absence a failure. The two
        must ask the same question of the same binary, or the lane is
        back to guessing.
        """
        entrypoint = _require('demo', 'entrypoint.sh')
        lane = _require('tools', 'demo', 'lane-assert.sh')

        probe = 'kerbside auth hash-password --help > /dev/null 2>&1'
        self.assertIn(
            probe, entrypoint,
            'demo/entrypoint.sh no longer decides on %r, so '
            'tools/demo/lane-assert.sh is asserting against a rule that '
            'has moved' % probe)
        self.assertIn(
            probe, lane,
            'tools/demo/lane-assert.sh must decide with the same probe '
            'demo/entrypoint.sh generates on, not with an assumption '
            'about which build the lane got')

    def test_the_lane_and_lane_up_default_the_source_the_same_way(self):
        """A hand run must assert against the image it just built.

        lane-up.sh defaults KERBSIDE_SOURCE, builds on it, and exports
        it; lane-assert.sh reads it to know the one case where the
        capability probe's answer is known in advance. Two different
        defaults would make a hand run assert the released behaviour of
        a checkout build, or the reverse -- and since the probe would
        then disagree with the cross-check, the symptom would be a
        failure blaming the image.
        """
        up = _require('tools', 'demo', 'lane-up.sh')
        lane = _require('tools', 'demo', 'lane-assert.sh')

        up_default = re.search(
            r'KERBSIDE_SOURCE="\$\{KERBSIDE_SOURCE:-([^}"]+)\}"', up)
        self.assertIsNotNone(
            up_default,
            'tools/demo/lane-up.sh no longer defaults KERBSIDE_SOURCE in '
            'the form this test reads')
        lane_default = re.search(
            r'"\$\{KERBSIDE_SOURCE:-([^}"]+)\}"', lane)
        self.assertIsNotNone(
            lane_default,
            'tools/demo/lane-assert.sh should read '
            '${KERBSIDE_SOURCE:-...} rather than assume a build')
        self.assertEqual(
            up_default.group(1), lane_default.group(1),
            'tools/demo/lane-up.sh builds %r by default and '
            'tools/demo/lane-assert.sh asserts against %r'
            % (up_default.group(1), lane_default.group(1)))
