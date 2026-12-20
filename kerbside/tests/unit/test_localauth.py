import os
from unittest import mock

from click.testing import CliRunner
import pydantic
import testtools

from kerbside import config as kerbside_config
from kerbside import localauth
from kerbside import main


class PasswordHashTestCase(testtools.TestCase):
    def test_the_right_password_verifies(self):
        encoded = localauth.hash_password('correct horse')
        self.assertTrue(localauth.verify_password('correct horse', encoded))

    def test_a_wrong_password_does_not(self):
        encoded = localauth.hash_password('correct horse')
        self.assertFalse(localauth.verify_password('correct horsf', encoded))
        self.assertFalse(localauth.verify_password('', encoded))

    def test_each_hash_has_its_own_salt(self):
        self.assertNotEqual(localauth.hash_password('pw'),
                            localauth.hash_password('pw'))

    def test_the_encoding_survives_an_environment_variable(self):
        # Set through docker compose and shells as often as through the
        # INI file, both of which expand a dollar sign.
        encoded = localauth.hash_password('pw')
        self.assertTrue(encoded.startswith('scrypt:'))
        self.assertNotIn('$', encoded)
        self.assertNotIn('%', encoded)

    def test_malformed_hashes_are_refused(self):
        good = localauth.hash_password('pw').split(':')
        for bad in ['', 'pw', 'bcrypt:15:8:1:c2FsdHNhbHQ:aGFzaGhhc2hoYXNoaGFzaA',
                    ':'.join(['scrypt', 'x'] + good[2:]),
                    ':'.join(good[:4] + ['!!!', good[5]]),
                    ':'.join(good[:5] + ['c2hvcnQ']),
                    ':'.join(good[:5])]:
            self.assertRaises(ValueError, localauth.parse, bad)

    def test_a_cost_too_large_to_compute_is_refused(self):
        # A hash whose cost parameters ask for gigabytes per login would
        # turn every login attempt into a memory exhaustion.
        good = localauth.hash_password('pw').split(':')
        for log2_n, r in [('24', '8'), ('15', '1024'), ('31', '1'), ('0', '8')]:
            self.assertRaises(
                ValueError, localauth.parse,
                ':'.join(['scrypt', log2_n, r] + good[3:]))


class LocalAdminConfigTestCase(testtools.TestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(
            kerbside_config, 'INI_PATH', '/nonexistent/kerbside.ini')
        patcher.start()
        self.addCleanup(patcher.stop)

    def _config(self, **env):
        env = {'KERBSIDE_%s' % k: v for k, v in env.items()}
        with mock.patch.dict(os.environ, env):
            return kerbside_config.Config()

    def test_no_local_account_by_default(self):
        cfg = self._config()
        self.assertEqual('', cfg.LOCAL_ADMIN_USERNAME)
        self.assertEqual('', cfg.LOCAL_ADMIN_PASSWORD_HASH)

    def test_a_complete_account_is_accepted(self):
        encoded = localauth.hash_password('pw')
        cfg = self._config(LOCAL_ADMIN_USERNAME='admin',
                           LOCAL_ADMIN_PASSWORD_HASH=encoded)
        self.assertEqual('admin', cfg.LOCAL_ADMIN_USERNAME)

    def test_a_whitespace_only_username_is_no_account(self):
        cfg = self._config(LOCAL_ADMIN_USERNAME='   ')
        self.assertEqual('', cfg.LOCAL_ADMIN_USERNAME)

    def test_a_username_is_stripped(self):
        encoded = localauth.hash_password('pw')
        cfg = self._config(LOCAL_ADMIN_USERNAME=' admin ',
                           LOCAL_ADMIN_PASSWORD_HASH=encoded)
        self.assertEqual('admin', cfg.LOCAL_ADMIN_USERNAME)

    def test_an_extreme_parallelism_is_refused_at_startup(self):
        self.assertRaises(pydantic.ValidationError, self._config,
                          LOCAL_ADMIN_USERNAME='admin',
                          LOCAL_ADMIN_PASSWORD_HASH='scrypt:15:8:1000000:AAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAAA')

    def test_a_username_without_a_hash_is_refused(self):
        self.assertRaises(pydantic.ValidationError, self._config,
                          LOCAL_ADMIN_USERNAME='admin')

    def test_a_hash_without_a_username_is_refused(self):
        self.assertRaises(pydantic.ValidationError, self._config,
                          LOCAL_ADMIN_PASSWORD_HASH=localauth.hash_password('pw'))

    def test_a_plaintext_password_is_refused(self):
        # The likeliest mistake: the password itself where its hash belongs.
        self.assertRaises(pydantic.ValidationError, self._config,
                          LOCAL_ADMIN_USERNAME='admin',
                          LOCAL_ADMIN_PASSWORD_HASH='hunter2')


class HashPasswordCommandTestCase(testtools.TestCase):
    def _invoke(self, args, stdin):
        return CliRunner().invoke(
            main.cli, ['auth', 'hash-password'] + args, input=stdin)

    def test_stdin_password_is_hashed(self):
        result = self._invoke(['--stdin'], 'correct horse\n')
        self.assertEqual(0, result.exit_code, result.output)
        encoded = result.output.strip().split('\n')[-1]
        self.assertTrue(localauth.verify_password('correct horse', encoded))

    def test_prompted_password_must_be_confirmed(self):
        # A mistyped confirmation asks again, so the first password is not
        # the one hashed.
        result = self._invoke([], 'one\ntwo\nthree\nthree\n')
        self.assertEqual(0, result.exit_code, result.output)
        encoded = result.output.strip().split('\n')[-1]
        self.assertTrue(localauth.verify_password('three', encoded))

    def test_empty_password_is_refused(self):
        result = self._invoke(['--stdin'], '\n')
        self.assertNotEqual(0, result.exit_code)
        self.assertIn('empty password', result.output)
