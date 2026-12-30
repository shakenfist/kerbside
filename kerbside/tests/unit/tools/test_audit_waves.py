import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import testtools


# What the two scripts of a push audit make of the range they are given. How
# AUDIT_RANGE becomes that range is tools/audit/test-audit-range.sh's to test.
_AUDIT = Path(__file__).resolve().parents[4] / 'tools' / 'audit'
_WAVE1 = 'wave1.sh'
_WAVE2 = 'wave2-mechanical.sh'
_WAVES = (_WAVE1, _WAVE2)

# Printed by each wave as it starts its first check.
_FIRST_CHECK = '==='

_GIT_ENV = {
    'GIT_AUTHOR_NAME': 'Test',
    'GIT_AUTHOR_EMAIL': 'test@example.com',
    'GIT_COMMITTER_NAME': 'Test',
    'GIT_COMMITTER_EMAIL': 'test@example.com',
    # A developer's ~/.gitconfig must not decide whether these pass.
    'GIT_CONFIG_GLOBAL': os.devnull,
    'GIT_CONFIG_SYSTEM': os.devnull,
}


class AuditWaveTestCase(testtools.TestCase):
    """A clone of a small repository, on a branch, with the scripts in it.

    The scripts work on the repository they are in, so they are copied into
    the clone and committed there. A stub tox records what it was asked for.
    """

    def setUp(self):
        super().setUp()
        # An audit exports the range it is reading and then runs this suite,
        # and git exports GIT_DIR to a hook.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(('AUDIT_', 'GIT_'))}
        self.env.update(_GIT_ENV)

        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        self.repo = work / 'clone'
        self.tox_log = work / 'tox-log'

        stub = work / 'bin' / 'tox'
        stub.parent.mkdir()
        stub.write_text('#!/bin/sh\necho "$@" >> "%s"\n' % self.tox_log)
        stub.chmod(0o755)
        self.env['PATH'] = '%s:%s' % (stub.parent, self.env['PATH'])

        origin = work / 'origin.git'
        self.git('init', '-q', '--bare', '-b', 'develop', str(origin), cwd=work)
        self.git('clone', '-q', str(origin), str(self.repo), cwd=work)
        self.git('checkout', '-q', '-B', 'develop')
        (self.repo / 'tools' / 'audit').mkdir(parents=True)
        for script in _WAVES + ('audit-range.sh',):
            shutil.copy(_AUDIT / script, self.repo / 'tools' / 'audit' / script)
        self.write('kerbside/mod.py', 'import os\n')
        self.write('kerbside/rpc/kerbside_pb2.py', 'generated = 1\n')
        self.commit('base')
        self.git('push', '-q', 'origin', 'develop')
        self.git('remote', 'set-head', 'origin', 'develop')
        self.git('checkout', '-q', '-b', 'feature')

    def git(self, *args, cwd=None):
        return subprocess.run(
            ('git',) + args, cwd=cwd or self.repo, check=True, capture_output=True, text=True,
            env=self.env).stdout.strip()

    def write(self, path, content):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)

    def land(self, branch, path, content):
        """Land one commit on develop as a merge, and return its range."""
        self.git('checkout', '-q', '-b', branch, 'develop')
        self.write(path, content)
        self.commit(branch)
        self.git('checkout', '-q', 'develop')
        self.git('merge', '--no-ff', '-q', '-m', 'merge %s' % branch, branch)
        return '%s..%s' % (self.git('rev-parse', 'HEAD^1'), self.git('rev-parse', 'HEAD'))

    def lose(self, revision):
        """Delete the file or directory a revision names from git's store."""
        sha = self.git('rev-parse', revision)
        (self.repo / '.git' / 'objects' / sha[:2] / sha[2:]).unlink()

    def run_wave(self, wave, audit_range=None, tox=False):
        env = dict(self.env)
        if audit_range is not None:
            env['AUDIT_RANGE'] = audit_range
        if not tox:
            env['AUDIT_SKIP_TOX'] = '1'
        return subprocess.run(
            ['bash', 'tools/audit/%s' % wave], cwd=self.repo, capture_output=True, text=True, env=env)

    def assertStatus(self, status, result):
        self.assertEqual(status, result.returncode, result.stdout + result.stderr)

    def tox_calls(self):
        if not self.tox_log.exists():
            return []
        return self.tox_log.read_text().splitlines()


class AuditRangeUseTestCase(AuditWaveTestCase):
    """Neither wave passes over a range it could not read, or an empty one."""

    def test_a_bad_range_is_refused_before_the_first_check(self):
        self.write('kerbside/mod.py', 'import os\nimport sys\n')
        self.commit('work')

        # Each with what the message has to name.
        for audit_range, fault in (
                ('nosuchref..HEAD', 'nosuchref'),
                ('develop..nosuchtip', 'nosuchtip'),
                ('develop..HEAD nosuchref..HEAD', 'nosuchref'),
                ('   ', 'only whitespace'),
                ('HEAD..HEAD', 'changes nothing'),
                ('HEAD...HEAD', 'changes nothing'),
                ('develop..HEAD HEAD..HEAD', 'changes nothing'),
                ('derivation-failed', 'derivation-failed')):
            for wave in _WAVES:
                result = self.run_wave(wave, audit_range, tox=True)

                self.assertStatus(6, result)
                self.assertNotIn(_FIRST_CHECK, result.stdout, (wave, audit_range))
                self.assertIn(fault, result.stderr)
                self.assertNotIn('no commits were audited', result.stderr)
        self.assertEqual([], self.tox_calls())

    def test_no_default_branch_is_refused_before_the_first_check(self):
        self.git('remote', 'remove', 'origin')

        for wave in _WAVES:
            result = self.run_wave(wave, tox=True)

            self.assertStatus(6, result)
            self.assertNotIn(_FIRST_CHECK, result.stdout, wave)
        self.assertEqual([], self.tox_calls())

    def test_an_empty_default_range_does_not_pass(self):
        for wave in _WAVES:
            result = self.run_wave(wave)

            self.assertStatus(6, result)
            self.assertIn('no commits were audited', result.stdout + result.stderr)
            self.assertNotIn('PASS', result.stdout, wave)
            self.assertNotIn('(none)', result.stdout, wave)

    def test_the_default_range_starts_at_the_remote_branch(self):
        """Other people's work, which the local develop does not have yet."""
        base = self.git('rev-parse', 'develop')
        self.land('foreign', 'kerbside/foreign.py', 'print("not ours")\nassert foreign\n')
        self.git('push', '-q', 'origin', 'develop')
        self.git('checkout', '-q', '-B', 'feature')
        self.git('branch', '-q', '-f', 'develop', base)
        self.write('kerbside/mod.py', 'import os\nassert ours\n')
        self.commit('work')

        self.assertStatus(0, self.run_wave(_WAVE1))
        result = self.run_wave(_WAVE2)
        self.assertStatus(0, result)
        self.assertIn('assert ours', result.stdout)
        self.assertNotIn('foreign', result.stdout)

    def test_the_summary_names_the_commits(self):
        self.write('kerbside/mod.py', 'import os\nimport sys\n')
        self.commit('work')
        self.write('uncommitted.txt', 'x\n')

        for wave in _WAVES:
            result = self.run_wave(wave)

            self.assertStatus(0, result)
            self.assertIn('audited: %s..%s' % (self.git('rev-parse', 'develop'), self.git('rev-parse', 'HEAD')),
                          result.stdout)
            self.assertIn('uncommitted changes are not audited', result.stdout)

    def assertUnreadable(self, audit_range=None):
        for wave in _WAVES:
            result = self.run_wave(wave, audit_range)

            self.assertStatus(6, result)
            self.assertNotIn('complete', result.stdout, wave)
            self.assertNotIn('raw print() added in', result.stdout, wave)
            self.assertNotIn('no documentation files touched', result.stdout, wave)

    def test_a_diff_which_cannot_be_read_is_fatal(self):
        self.write('kerbside/mod.py', 'import os\nimport sys\n')
        self.commit('work')
        self.lose('HEAD~1:kerbside/mod.py')

        self.assertUnreadable()

    def test_content_which_cannot_be_read_is_fatal(self):
        """Lost from the last commit audited, and in none of the diffs."""
        for added in ('x = 1\n', 'print("boom")\n'):
            self.git('checkout', '-q', '-B', 'develop', 'origin/develop')
            name = 'a%d' % len(added)
            first = self.land('first-' + name, 'kerbside/one.py', added)
            self.write('kerbside/one.py', added + '# foreign %s\n' % name)
            self.commit('foreign')
            second = self.land('second-' + name, 'kerbside/two.py', 'x = 2\n')
            self.lose('HEAD:kerbside/one.py')

            self.assertUnreadable('%s %s' % (first, second))

    def test_files_which_cannot_be_listed_are_fatal(self):
        self.write('untouched/notes.txt', 'words\n')
        self.commit('a directory which the audited range does not change')
        for added in ('x = 1\n', 'print("boom")\n'):
            self.write('kerbside/mod.py', added)
            self.commit('work')
        self.lose('HEAD:untouched')

        self.assertUnreadable('HEAD~2..HEAD~1')
        self.assertUnreadable('HEAD~1..HEAD')

    def test_dependencies_which_cannot_be_read_are_fatal(self):
        self.write('pyproject.toml', 'dependencies = []\n')
        self.commit('work')
        self.lose('HEAD:pyproject.toml')

        result = self.run_wave(_WAVE2)

        self.assertStatus(6, result)
        self.assertNotIn('new alembic revisions', result.stdout)


class LintGateTestCase(AuditWaveTestCase):
    """What wave 1 asks tox for.

    tox -eflake8 lints the last commit unless it is told what to lint, and
    calls a commit with no python in it a pass.
    """

    def test_the_gate_is_given_every_audited_range(self):
        first = self.land('one', 'kerbside/one.py', 'x = 1\n')
        second = self.land('two', 'kerbside/two.py', 'x = 2\n')

        self.assertStatus(0, self.run_wave(_WAVE1, '%s %s' % (first, second), tox=True))

        self.assertEqual(['-eflake8 -- -RANGE %s %s' % (first, second), '-epy3'], self.tox_calls())

    def test_an_empty_default_still_gates_the_whole_tree(self):
        self.write('untracked.py', 'x = 1\n')

        result = self.run_wave(_WAVE1, tox=True)

        self.assertStatus(6, result)
        self.assertEqual(['-eflake8 -- kerbside/mod.py', '-epy3'], self.tox_calls())

    def test_a_failing_gate_is_fatal(self):
        self.write('kerbside/mod.py', 'import os\nimport sys\n')
        self.commit('work')
        stub = Path(self.env['PATH'].split(':')[0]) / 'tox'

        for failing, status in (('-eflake8', 1), ('-epy3', 2)):
            stub.write_text('#!/bin/sh\n[ "$1" != %s ]\n' % failing)
            self.assertStatus(status, self.run_wave(_WAVE1, tox=True))


class StyleCheckTestCase(AuditWaveTestCase):
    """Wave 1's two fatal checks, and its advisory ones.

    A check which has stopped looking at anything still says PASS, so each
    is shown finding something as well as passing.
    """

    def test_a_clean_diff_passes(self):
        self.write('kerbside/mod.py', 'import os\nimport sys\n')
        self.commit('add an import')

        result = self.run_wave(_WAVE1)

        self.assertStatus(0, result)
        self.assertIn('no raw print() added', result.stdout)
        self.assertIn('no bare except added', result.stdout)
        self.assertNotIn('ADVISORY', result.stdout)

    def test_an_added_print_is_fatal(self):
        self.write('kerbside/mod.py', 'import os\nprint("hi")\n')
        self.commit('add a print')

        result = self.run_wave(_WAVE1)

        self.assertStatus(3, result)
        self.assertIn('raw print() added', result.stdout)

    def test_an_added_bare_except_is_fatal(self):
        self.write('kerbside/mod.py', 'import os\ntry:\n    pass\nexcept:\n    pass\n')
        self.commit('add a bare except')

        result = self.run_wave(_WAVE1)

        self.assertStatus(4, result)
        self.assertIn("bare 'except:' added", result.stdout)

    def test_a_pre_existing_print_is_not_fatal(self):
        self.write('kerbside/mod.py', 'import os\nprint("hi")\n')
        self.commit('a print that is already there')
        self.write('kerbside/mod.py', 'import os\nprint("hi")\nx = 1\n')
        self.commit('touch the file without adding a print')

        self.assertStatus(0, self.run_wave(_WAVE1, 'HEAD~1..HEAD'))
        self.assertStatus(3, self.run_wave(_WAVE1))

    def test_a_print_in_a_test_or_a_generated_file_is_not_fatal(self):
        self.write('kerbside/tests/unit/test_x.py', 'print("hi")\n')
        self.write('kerbside/rpc/kerbside_pb2.py', 'print("hi")\n')
        self.commit('add prints which are allowed')

        self.assertStatus(0, self.run_wave(_WAVE1))

    def test_the_marker_exempts_and_says_so(self):
        self.write('kerbside/mod.py', 'import os\n# audit-allow-print\nprint("hi")\n')
        self.commit('add an exempted print')

        result = self.run_wave(_WAVE1)

        self.assertStatus(0, result)
        self.assertIn('suppressed', result.stdout)
        self.assertIn('kerbside/mod.py', result.stdout)

    def test_a_test_file_naming_the_marker_grants_no_exemption(self):
        """Documenting the marker must not disable the gate."""
        self.write('kerbside/tests/unit/test_x.py', '# the marker is audit-allow-print\nx = 1\n')
        self.write('kerbside/mod.py', 'import os\nprint("boom")\n')
        self.commit('mention the marker in a test and add a print')

        result = self.run_wave(_WAVE1)

        self.assertStatus(3, result)
        self.assertNotIn('suppressed', result.stdout)

    def test_an_uncommitted_marker_grants_no_exemption(self):
        self.write('kerbside/mod.py', 'import os\nprint("boom")\n')
        self.commit('add a print')
        self.write('kerbside/mod.py', 'import os\n# audit-allow-print\nprint("boom")\n')

        self.assertStatus(3, self.run_wave(_WAVE1))

    def test_a_moved_file_adds_only_what_changed_in_it(self):
        self.write('kerbside/old.py', 'x = 1\n' * 50 + 'print("hi")\n')
        self.commit('a print that is already there')
        self.git('mv', 'kerbside/old.py', 'kerbside/new.py')
        self.commit('move it')

        self.assertStatus(0, self.run_wave(_WAVE1, 'HEAD~1..HEAD'))

    def test_a_print_in_an_awkwardly_named_file_is_caught(self):
        for name in ('caf\u00e9.py', 'a[1].py', 'a file.py'):
            self.git('checkout', '-q', '-B', 'feature', 'develop')
            self.write('kerbside/%s' % name, 'print("boom")\n')
            self.commit('add a print')

            self.assertStatus(3, self.run_wave(_WAVE1))

    def test_a_print_in_either_of_two_ranges_is_caught(self):
        first = self.land('one', 'kerbside/one.py', 'x = 1\n')
        second = self.land('two', 'kerbside/two.py', 'print("boom")\n')
        third = self.land('three', 'kerbside/three.py', 'x = 3\n')

        self.assertStatus(3, self.run_wave(_WAVE1, '%s %s' % (first, second)))
        self.assertStatus(3, self.run_wave(_WAVE1, '%s %s' % (second, third)))

    def test_a_foreign_print_between_two_ranges_is_not_the_plans(self):
        first = self.land('one', 'kerbside/one.py', 'x = 1\n')
        self.write('kerbside/one.py', 'x = 1\nprint("not ours")\n')
        self.commit('a foreign commit touching a path of the plan')
        second = self.land('two', 'kerbside/two.py', 'z = 3\n')

        self.assertStatus(0, self.run_wave(_WAVE1, '%s %s' % (first, second)))
        # The span does hold it, so it did not go missing some other way.
        span = '%s..%s' % (first.split('..')[0], second.split('..')[1])
        self.assertStatus(3, self.run_wave(_WAVE1, span))

    def test_the_advisory_checks_report_and_do_not_fail(self):
        self.write('kerbside/tests/unit/test_x.py', 'x = 1\ny = "%s"\n' % ('y' * 120))
        self.write('kerbside/mod.py', 'import os\ntry:\n    pass  \nexcept Exception:\n    raise\n')
        self.commit('three things to look at')
        self.write('kerbside/tests/unit/test_x.py', 'x = 1\n')

        result = self.run_wave(_WAVE1)

        self.assertStatus(0, result)
        self.assertIn("ADVISORY: 'except Exception' added", result.stdout)
        self.assertIn('ADVISORY: trailing whitespace on added lines', result.stdout)
        self.assertIn('kerbside/tests/unit/test_x.py:2: 126 chars', result.stdout)


class ReportTestCase(AuditWaveTestCase):
    """Each of wave 2's reports finds what it is for, and only that."""

    def report(self, result, heading):
        """The lines under a heading, up to the next blank one."""
        lines = result.stdout.splitlines()
        start = next(i for i, line in enumerate(lines) if heading in line)
        return lines[start + 1:lines.index('', start)]

    def test_each_report_finds_its_subject(self):
        # Unlike anything added below, or git calls it a rename.
        self.write('kerbside/gone.py', 'removed = True\n')
        self.write('docs/gone.md', 'removed\n')
        self.write('pyproject.toml', 'dependencies = ["old"]\n')
        self.commit('things to change')
        self.write('kerbside/mod.py', (
            'import os  # noqa\n'
            '# TODO: later\n'
            '# TODO: see docs/plans/ for this one\n'
            'try:\n'
            '    assert os\n'
            'except Exception:\n'
            '    raise\n'))
        self.write('kerbside/tests/unit/test_x.py', 'def test_x():\n    assert True\n')
        self.write('kerbside/rpc/kerbside_pb2.py', 'generated = 2\n')
        self.write('kerbside/migrations/versions/1_a.py', 'x = 1\n')
        self.write('pyproject.toml', 'dependencies = ["new"]\n')
        self.write('README.md', 'words\n')
        self.write('kerbside/README.md', 'words\n')
        (self.repo / 'kerbside' / 'gone.py').unlink()
        (self.repo / 'docs' / 'gone.md').unlink()
        self.commit('work')
        # Read from the commit and not from the working tree.
        self.write('kerbside/mod.py', '# FIXME: not committed\n')

        result = self.run_wave(_WAVE2, 'HEAD~1..HEAD')

        self.assertStatus(0, result)
        self.assertEqual(['kerbside/mod.py:2:# TODO: later'], self.report(result, 'TODO / FIXME'))
        self.assertEqual(['+import os  # noqa'], self.report(result, '# noqa annotations'))
        self.assertEqual(
            ['new test_ functions: 1', 'python files changed (excl. generated pb2): 4'],
            self.report(result, 'new test count'))
        self.assertEqual(['README.md', 'docs/gone.md'], sorted(self.report(result, 'doc files touched')))
        excepts = self.report(result, 'new broad')
        self.assertEqual(1, len(excepts), excepts)
        self.assertIn('+except Exception:', excepts[0])
        asserts = self.report(result, 'new assert')
        self.assertEqual(1, len(asserts), asserts)
        self.assertIn('assert os', asserts[0])
        self.assertEqual(
            ['-dependencies = ["old"]', '+dependencies = ["new"]'], self.report(result, 'dependency changes'))
        self.assertEqual(['kerbside/migrations/versions/1_a.py'], self.report(result, 'new alembic revisions'))

    def test_a_report_with_nothing_to_say_says_so(self):
        self.write('notes.txt', 'words\n')
        self.commit('nothing any report is about')

        result = self.run_wave(_WAVE2)

        self.assertStatus(0, result)
        for heading in ('TODO / FIXME', '# noqa annotations', 'new broad', 'new assert', 'dependency changes',
                        'new alembic revisions'):
            self.assertEqual(['(none)'], self.report(result, heading), heading)
        self.assertEqual(
            ['new test_ functions: 0', 'python files changed (excl. generated pb2): 0'],
            self.report(result, 'new test count'))
        self.assertIn('no documentation files touched', result.stdout)

    def test_every_range_is_reported_on(self):
        first = self.land('one', 'kerbside/one.py', 'assert one\n')
        self.land('foreign', 'kerbside/foreign.py', 'assert foreign\n')
        second = self.land('two', 'kerbside/two.py', 'assert two\n')

        result = self.run_wave(_WAVE2, '%s %s' % (first, second))

        self.assertStatus(0, result)
        asserts = '\n'.join(self.report(result, 'new assert'))
        self.assertIn('assert one', asserts)
        self.assertIn('assert two', asserts)
        self.assertNotIn('foreign', result.stdout)
