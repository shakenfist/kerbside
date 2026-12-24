import importlib.util
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

import testtools


# check-backend-tls-claims.py lives in tools/ (outside the importable
# package) and its filename contains hyphens, so load it as a module by
# path, exactly as test_check_pypi_storage.py does.
_TOOLS = Path(__file__).resolve().parents[4] / 'tools' / 'lint'
_CHECK_PATH = _TOOLS / 'check-backend-tls-claims.py'
_spec = importlib.util.spec_from_file_location(
    'check_backend_tls_claims', _CHECK_PATH)
check_backend_tls_claims = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_backend_tls_claims)


# A bullet docs/use-cases/ovirt.md once carried. A VM the engine
# reports with no host yields no subject, so the claim is false as
# written, and it names no condition at all.
UNCONDITIONAL = """- **The backend leg is pinned.** Kerbside verifies the
  hypervisor's certificate against the engine CA *and* pins the
  certificate subject it discovered from the engine, so a
  redirected backend connection fails rather than succeeding
  quietly.
"""

# The same claim with its condition named, which is what shipped.
CONDITIONAL = """- **The backend leg is pinned where the engine supplies a
  subject.** Kerbside verifies the hypervisor's certificate
  against the engine CA *and* pins the certificate subject it
  discovered from the engine. A VM the engine reports with no
  host leaves that subject unset, and an unset subject relays
  the leg unpinned rather than erroring.
"""

# Review of pull request #469 wrote this into placement.md and the
# check passed, because `configured` was in the conditional vocabulary
# while naming no condition. This is the regression case for that.
CONFIGURED = """- **The WAN leg is encrypted end to end.** Kerbside connects
  to the configured hypervisor over TLS and pins the certificate
  subject it was given, so the long hop is always protected.
"""

# A tunnel-only source's bullet. The strong claim is true there, but
# only because of two facts the block states, in words the vocabulary
# already has: a VM is reached `only` through the proxy, and a tunnel
# `without` a subject is refused. `tunnel` is not a condition word.
# The checker works per block, so the heading's own `only` is enough
# to pass this: the test does not protect either body sentence.
TUNNEL_CONDITIONAL = """- **The backend leg's SPICE session is TLS and pinned, because
  there is only one way in.** Kerbside reaches a VM only through
  the proxy, so every backend connection is a tunnel: a plaintext
  CONNECT to the proxy, then a SPICE session that is TLS inside it.
  A tunnel without a node certificate subject is refused.
"""

# A tunnel-only page's heading names the far end of the leg as qemu,
# not as a node or a hypervisor.
QEMU_UNCONDITIONAL = """- **The SPICE session to qemu is TLS and pinned.** Every connection
  is a tunnel to the proxy.
"""

# The same bullet with its condition sentences removed.
TUNNEL_UNCONDITIONAL = """- **The backend leg's SPICE session is TLS and pinned.** Every
  backend connection is a tunnel: a plaintext CONNECT to the proxy,
  then a SPICE session that is TLS inside it, and the tunnel pins the
  certificate subject of the node.
"""


def _claims(markdown):
    """Run the check over a temporary file and return its findings."""
    handle, path = tempfile.mkstemp(suffix='.md')
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as f:
            f.write(markdown)
        return list(check_backend_tls_claims.claims(path))
    finally:
        os.unlink(path)


class ClaimDetectionTestCase(testtools.TestCase):
    """The cases the check exists for, and the ones it must not flag."""

    def test_unconditional_claim_is_caught(self):
        found = _claims(UNCONDITIONAL)

        self.assertEqual(1, len(found))
        self.assertIn('pinned', found[0][1])

    def test_naming_the_condition_passes(self):
        self.assertEqual([], _claims(CONDITIONAL))

    def test_a_tunnel_page_naming_its_condition_passes(self):
        """A tunnel-only page states its condition with `only`/`without`."""
        self.assertEqual([], _claims(TUNNEL_CONDITIONAL))

    def test_naming_the_tunnel_is_not_naming_a_condition(self):
        """`tunnel` is not a condition word.

        Nearly every block on a tunnel-only page names the tunnel, so
        the word would exempt the whole page.
        """
        found = _claims(TUNNEL_UNCONDITIONAL)

        self.assertEqual(1, len(found))
        self.assertIn('TLS and pinned', found[0][1])

    def test_naming_qemu_is_naming_the_backend(self):
        found = _claims(QEMU_UNCONDITIONAL)

        self.assertEqual(1, len(found))
        self.assertIn('qemu is TLS and pinned', found[0][1])

    def test_a_bare_predicative_tls_claim_is_caught(self):
        """"is TLS" was the one way of claiming it the guard could not
        read: the pattern had "over TLS" and "TLS'd" but no copula, so
        a sentence asserting it in the plainest words passed with no
        condition attached (#659)."""
        found = _claims('The backend connection is TLS and checked.\n')

        self.assertEqual(1, len(found))
        self.assertIn('is TLS', found[0][1])

    def test_other_copulas_are_read_the_same_way(self):
        for sentence in ('The node connections are TLS.\n',
                         'The hypervisor leg was TLS.\n',
                         'The backend leg will be TLS.\n',
                         'The leg to the node has been TLS since v0.5.\n'):
            self.assertEqual(1, len(_claims(sentence)), sentence)

    def test_the_copulas_match_the_assertion_vocabulary(self):
        """Neither pattern may carry an alternative the other lacks.

        A claim must satisfy both conjuncts, so a copula in CRYPTO that
        ASSERTS does not have is dead: it can never be reported. The
        reverse, adding `stays`, `remains` and `becomes` to ASSERTS to
        match, turned the ovirt.md row describing which field "becomes
        the pin" into a false positive, so both lists stay as they are.
        """
        for copula in ('is', 'are', 'was', 'were', 'be', 'been'):
            self.assertTrue(
                check_backend_tls_claims.CRYPTO.search('it %s TLS' % copula),
                copula)
            self.assertTrue(
                check_backend_tls_claims.ASSERTS.search('it %s TLS' % copula),
                copula)
        for copula in ('stays', 'remains', 'becomes'):
            self.assertIsNone(
                check_backend_tls_claims.CRYPTO.search('it %s TLS' % copula),
                copula)

    def test_tls_as_reachability_is_not_a_claim(self):
        """A bare \\bTLS\\b would have been the wrong fix.

        Naming a port is not asserting transport security, and these
        pages name both ports constantly. The copula is what separates
        the two.
        """
        self.assertEqual([], _claims(
            'The proxy dials both the plaintext and TLS ports of the '
            'node.\n'))

    def test_a_predicative_claim_naming_its_condition_passes(self):
        self.assertEqual([], _claims(
            'The backend connection is TLS only when the hypervisor '
            'rejects plaintext.\n'))

    def test_configured_alone_does_not_exempt_a_block(self):
        """`configured` is a noun modifier, not a condition marker.

        These pages say "configured cloud" and "configured source"
        constantly, so having it in the conditional vocabulary
        exempted most of the corpus. Do not add it back.
        """
        found = _claims(CONFIGURED)

        self.assertEqual(1, len(found))
        self.assertIn('configured hypervisor', found[0][1])

    def test_a_noun_phrase_with_no_finite_verb_is_caught(self):
        """The shape docs/index.md's Use Cases table uses.

        The oVirt row said "host-subject pinned TLS to the hypervisor"
        while the page two lines away had just qualified it. There is
        no finite verb in that cell at all.
        """
        found = _claims(
            '| [oVirt](use-cases/ovirt.md) | Replaces the SPICE proxy '
            'with a front door: host-subject pinned TLS to the '
            'hypervisor | merge tier |\n')

        self.assertEqual(1, len(found))

    def test_should_alone_does_not_exempt_a_block(self):
        """`should` is advice to the reader, not a condition."""
        found = _claims(
            '- **The backend leg is pinned.** Operators should read\n'
            '  the proxy architecture reference for the detail.\n')

        self.assertEqual(1, len(found))

    def test_none_alone_does_not_exempt_a_block(self):
        """`none` is usually a quantifier over something else."""
        found = _claims(
            '- **The backend leg is pinned.** None of the four\n'
            '  sources need extra configuration for it.\n')

        self.assertEqual(1, len(found))

    def test_reachability_is_not_a_claim(self):
        """Naming both ports is a firewall prerequisite, not a claim."""
        self.assertEqual([], _claims(
            'Kerbside needs L3 reachability to every hypervisor\n'
            "node's VDI ports, both the plaintext and TLS ports.\n"))

    def test_a_bare_cross_reference_is_a_known_false_positive(self):
        """Pin this limit so nobody assumes it is handled.

        "is" satisfies the assertion pattern, so a sentence that only
        points at another document reads as a claim. In the tree these
        survive because their block names a condition; standing alone
        they would be flagged, and tightening the pattern to exclude
        them was not worth the claims it would then miss.
        """
        self.assertEqual(1, len(_claims(
            'The full detail of backend pinning is in the proxy\n'
            'architecture reference.\n')))

    def test_a_claim_in_a_heading_is_caught(self):
        """Headings used to be blanked before they were examined.

        That made a claim written as a heading invisible, which was
        not among the limits the docstring states -- an unknown gap
        rather than a known one.
        """
        found = _claims(
            '## The backend leg is pinned to the hypervisor always\n')

        self.assertEqual(1, len(found))

    def test_fenced_blocks_are_skipped(self):
        """Diagram labels state an outcome the prose conditions."""
        self.assertEqual([], _claims(
            '```mermaid\n'
            'flowchart TD\n'
            '    a -- "the backend leg is pinned" --> b\n'
            '```\n'))


class SentenceSplittingTestCase(testtools.TestCase):
    """Splitting decides what a claim is allowed to be matched against."""

    def test_a_file_name_does_not_end_a_sentence(self):
        """`backend.rs` used to split a claim into two fragments.

        Neither fragment matched on its own, so the split was a false
        negative rather than only a cosmetic problem.
        """
        found = _claims(
            'Per backend.rs the backend leg is pinned to the\n'
            'subject.\n')

        self.assertEqual(1, len(found))
        self.assertIn('backend.rs', found[0][1])
        self.assertTrue(found[0][1].endswith('subject.'))

    def test_emphasis_does_not_truncate_the_reported_sentence(self):
        """The report used to print the mangled `- **The backend leg`."""
        found = _claims(UNCONDITIONAL)

        self.assertEqual(1, len(found))
        self.assertEqual('- The backend leg is pinned.', found[0][1])

    def test_one_finding_per_block(self):
        """A bold lead-in and the sentence expanding it are one claim."""
        self.assertEqual(1, len(_claims(UNCONDITIONAL)))

    def test_snake_case_identifiers_survive(self):
        """Stripping underscore emphasis mangled host_subject."""
        found = _claims(
            'The backend leg is pinned to host_subject always.\n')

        self.assertEqual(1, len(found))
        self.assertIn('host_subject', found[0][1])


class RepositoryTestCase(testtools.TestCase):
    """The check against the tree it ships with."""

    def test_paths_resolve_without_relying_on_the_working_directory(self):
        """default_paths() globbed bare relative patterns.

        From any cwd but the repository root it returned [], so the
        coverage assertion below passed only because stestr happens to
        run from the root.
        """
        original = os.getcwd()
        try:
            os.chdir(tempfile.gettempdir())
            paths = check_backend_tls_claims.default_paths()
        finally:
            os.chdir(original)

        self.assertIn('docs/index.md', paths)

    def test_the_use_cases_pages_and_the_index_are_covered(self):
        """docs/index.md is in scope, not only docs/use-cases/.

        Its Use Cases table describes the same pages in the same terms
        and drifted the same way, so dropping it would leave the claim
        restated one directory up from where it was corrected.
        """
        paths = check_backend_tls_claims.default_paths()

        self.assertIn('docs/index.md', paths)
        self.assertIn('docs/use-cases/ovirt.md', paths)

    def test_the_deployment_pages_are_scanned(self):
        """A page under docs/deployment/ is checked like a use case.

        Those pages describe TLS material, so they are where an
        unconditional claim would reappear. The real tree shows the
        pattern is in scope. The real pages make no such claim, so a
        built tree with one, and the guard's root pointed at it, shows
        that a claim there fails the check.
        """
        self.assertIn('docs/deployment/manual.md',
                      check_backend_tls_claims.default_paths())

        # Every pattern in DOC_PATHS has to match something, or the
        # check refuses to report at all, so the built tree carries an
        # innocuous file for the other two patterns.
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'docs', 'deployment'))
            os.makedirs(os.path.join(root, 'docs', 'use-cases'))
            for relative, content in (
                    (('docs', 'deployment', 'x.md'), UNCONDITIONAL),
                    (('docs', 'use-cases', 'y.md'), 'Nothing to see.\n'),
                    (('docs', 'index.md'), 'Nothing to see.\n')):
                with open(os.path.join(root, *relative), 'w',
                          encoding='utf-8') as f:
                    f.write(content)

            with mock.patch.object(
                    check_backend_tls_claims, 'repository_root',
                    return_value=root):
                paths = check_backend_tls_claims.default_paths()
                with mock.patch('sys.stderr', new=io.StringIO()):
                    verdict = check_backend_tls_claims.main()

        self.assertIn('docs/deployment/x.md', paths)
        self.assertEqual(1, verdict)

    def test_the_documentation_passes(self):
        self.assertEqual(
            0, check_backend_tls_claims.main(), 'documentation has an '
            'unconditional backend TLS or pinning claim')

    def test_every_doc_pattern_matches_something_in_this_tree(self):
        """A pattern that matches nothing is the guard gone blind."""
        self.assertEqual([], check_backend_tls_claims.unmatched_doc_patterns())

    def test_a_tree_with_no_documentation_fails_rather_than_passing(self):
        """CI runs this bare, so a renamed docs/ must not read as clean.

        It reported "No unconditional backend TLS or pinning claims in
        0 documentation files" and exited 0 (#641).
        """
        with tempfile.TemporaryDirectory() as root:
            with mock.patch.object(
                    check_backend_tls_claims, 'repository_root',
                    return_value=root):
                stderr = io.StringIO()
                with mock.patch('sys.stderr', new=stderr):
                    verdict = check_backend_tls_claims.main()

        self.assertEqual(2, verdict)
        self.assertIn('no documentation matched', stderr.getvalue())

    def test_one_pattern_matching_nothing_is_enough_to_fail(self):
        """The failure the real-tree assertions could not have caught.

        A total collapse would break the assertions on docs/index.md
        above. One of three patterns going empty would not.
        """
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'docs', 'use-cases'))
            for relative in (('docs', 'use-cases', 'y.md'),
                             ('docs', 'index.md')):
                with open(os.path.join(root, *relative), 'w',
                          encoding='utf-8') as f:
                    f.write('Nothing to see.\n')

            with mock.patch.object(
                    check_backend_tls_claims, 'repository_root',
                    return_value=root):
                unmatched = check_backend_tls_claims.unmatched_doc_patterns()
                stderr = io.StringIO()
                with mock.patch('sys.stderr', new=stderr):
                    verdict = check_backend_tls_claims.main()

        self.assertEqual(['docs/deployment/*.md'], unmatched)
        self.assertEqual(2, verdict)
        self.assertIn('docs/deployment/*.md', stderr.getvalue())

    def test_it_reports_rather_than_crashing_without_utf8(self):
        """The pages are full of em dashes.

        Under an ASCII locale an unqualified open() died with a
        UnicodeDecodeError traceback instead of a verdict.
        """
        env = dict(os.environ)
        env.update({'LC_ALL': 'C', 'LANG': 'C', 'PYTHONUTF8': '0',
                    'PYTHONCOERCECLOCALE': '0'})

        result = subprocess.run(
            [sys.executable, str(_CHECK_PATH)], env=env,
            capture_output=True, text=True)

        self.assertNotIn('UnicodeDecodeError', result.stderr)
        self.assertEqual(0, result.returncode, result.stderr)
