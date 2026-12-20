import os
import re
import subprocess
import tomllib
from unittest import mock

import testtools

from kerbside import consoletoken
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()
_RULE_ID = 'kerbside-console-token'

# SPICE_MAX_PASSWORD_LENGTH is 60 bytes including the NUL terminator.
SPICE_MAX_PASSWORD_CHARACTERS = 59


def _rule():
    with open(os.path.join(_ROOT, '.gitleaks.toml'), 'rb') as f:
        config = tomllib.load(f)
    for rule in config.get('rules', []):
        if rule.get('id') == _RULE_ID:
            return rule
    raise AssertionError('.gitleaks.toml has no %s rule' % _RULE_ID)


class TokenFormatTestCase(testtools.TestCase):
    def test_a_generated_token_is_valid(self):
        token = consoletoken.generate_token()
        self.assertTrue(token.startswith('kbt_'))
        self.assertEqual(consoletoken.TOKEN_LENGTH, len(token))
        self.assertTrue(consoletoken.looks_valid(token))

    def test_tokens_differ(self):
        self.assertNotEqual(consoletoken.generate_token(), consoletoken.generate_token())

    def test_a_token_fits_in_a_spice_password(self):
        self.assertLessEqual(consoletoken.TOKEN_LENGTH, SPICE_MAX_PASSWORD_CHARACTERS)

    def test_lookalikes_are_not_valid(self):
        token = consoletoken.generate_token()
        body = token[len(consoletoken.PREFIX):]
        flipped = token[:-1] + ('A' if token[-1] != 'A' else 'B')
        for lookalike in (token[:-1], token + 'A', flipped, 'sfk_' + body,
                          token[:10] + '-' + token[11:], None, 42, b'kbt_'):
            self.assertFalse(consoletoken.looks_valid(lookalike), lookalike)

    def test_a_short_token_with_a_good_checksum_is_not_valid(self):
        payload = consoletoken.PREFIX + 'A' * (consoletoken.BODY_LENGTH - 1)
        self.assertFalse(consoletoken.looks_valid(payload + consoletoken._checksum(payload)))

    def test_a_pre_prefix_token_is_not_valid(self):
        # Tokens minted before the prefix are 48 characters of base62.
        self.assertFalse(consoletoken.looks_valid('A' * 48))


class CreateTokenTestCase(testtools.TestCase):
    def test_create_token_stores_a_valid_token(self):
        with mock.patch('kerbside.consoletoken.db.add_token') as add_token, \
             mock.patch('kerbside.consoletoken.db.add_audit_event'):
            consoletoken.create_token('sf1', 'uuid1')
        token = add_token.call_args[0][0]
        self.assertTrue(consoletoken.looks_valid(token), token)


class GitleaksRuleTestCase(testtools.TestCase):
    """The scanner's rule against the generator it is meant to catch."""

    def setUp(self):
        super().setUp()
        if not _ROOT:
            self.skipTest('not running from a checkout')

    def test_the_rule_matches_a_generated_token(self):
        regex = re.compile(_rule()['regex'])
        for _ in range(20):
            token = consoletoken.generate_token()
            self.assertEqual(token, regex.search(' %s ' % token).group(0))

    def test_the_allowlisted_shape_is_never_valid(self):
        # zzzzzz as base62 exceeds the largest CRC32, so no token ends in it.
        allowlisted = _rule()['allowlist']['regexes']
        self.assertEqual(['kbt_[A-Za-z0-9]{32}zzzzzz'], allowlisted)
        example = 'kbt_' + 'A' * 32 + 'zzzzzz'
        self.assertTrue(re.fullmatch(allowlisted[0], example))
        self.assertFalse(consoletoken.looks_valid(example))
        self.assertGreater(62 ** 6 - 1, 0xffffffff)

    def test_no_tracked_file_holds_a_valid_token(self):
        """The scan is gitleaks' by shape; this one knows the checksum."""
        try:
            out = subprocess.check_output(['git', 'ls-files', '-z'], cwd=_ROOT)
        except (OSError, subprocess.CalledProcessError) as e:
            raise self.skipException('cannot list tracked files: %s' % e)
        shape = re.compile(rb'kbt_[A-Za-z0-9]{38}')
        found = []
        for relpath in out.decode().split('\0'):
            path = os.path.join(_ROOT, relpath)
            if not relpath or not os.path.isfile(path):
                continue
            with open(path, 'rb') as f:
                # The tree commits disk images; a NUL in the first block
                # is git's own test for binary, as in test_gitleaks_config.
                head = f.read(8192)
                if b'\0' in head:
                    continue
                data = head + f.read()
            for match in shape.finditer(data):
                if consoletoken.looks_valid(match.group(0).decode()):
                    found.append(relpath)
        self.assertEqual([], found)
