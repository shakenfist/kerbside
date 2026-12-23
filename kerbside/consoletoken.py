import secrets
import string
import time
import zlib

from shakenfist_utilities import logs

from kerbside.config import config
from kerbside import db
from kerbside import util


LOG, _ = logs.setup(__name__, **util.configure_logging())


class TokenFailure(Exception):
    ...


# A console token is <PREFIX><BODY_LENGTH chars of base62 random><
# CHECKSUM_LENGTH chars of base62 CRC32 of everything before it>, the shape
# Shaken Fist's sfk_ keys and GitHub's ghp_ tokens have. The prefix makes a
# leaked one greppable and gives .gitleaks.toml a rule for it; the checksum
# lets a scanner tell a real one from an example without asking Kerbside.
# The body is about 190 bits.
#
# The token is the SPICE password, and SPICE_MAX_PASSWORD_LENGTH is 60
# bytes including the NUL, so the whole token must stay at or under 59
# characters.
PREFIX = 'kbt_'
BODY_LENGTH = 32
CHECKSUM_LENGTH = 6
ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits
TOKEN_LENGTH = len(PREFIX) + BODY_LENGTH + CHECKSUM_LENGTH


def _base62(value, width):
    """Encode an integer as fixed-width base62, most significant first."""
    out = []
    for _ in range(width):
        value, remainder = divmod(value, len(ALPHABET))
        out.append(ALPHABET[remainder])
    return ''.join(reversed(out))


def _checksum(payload):
    return _base62(zlib.crc32(payload.encode('utf-8')), CHECKSUM_LENGTH)


def generate_token():
    """A new console token value. It is not stored."""
    payload = PREFIX + ''.join(secrets.choice(ALPHABET) for _ in range(BODY_LENGTH))
    return payload + _checksum(payload)


def looks_valid(token):
    """Is this shaped like a token generate_token() made, checksum included?

    Says nothing about whether the token exists or has expired.
    """
    if not isinstance(token, str) or not token.startswith(PREFIX):
        return False
    if len(token) != TOKEN_LENGTH:
        return False
    if any(c not in ALPHABET for c in token[len(PREFIX):]):
        return False
    return secrets.compare_digest(token[-CHECKSUM_LENGTH:], _checksum(token[:-CHECKSUM_LENGTH]))


def create_token(source, uuid):
    attempts = 0

    while attempts < 5:
        try:
            token = generate_token()
            session_id = ''.join(secrets.choice(ALPHABET) for i in range(12))
            now = int(time.time())
            expiry = now + (config.CONSOLE_TOKEN_DURATION * 60)

            # Store the token and return
            db_token = db.add_token(token, session_id, source, uuid, now, expiry)
            LOG.with_fields({
                'source': source,
                'uuid': uuid,
                'session_id': session_id
            }).info('Created authentication token')
            db.add_audit_event(
                source, uuid, session_id, None, None, None,
                'Created authentication token for session.')

            return db_token

        except db.ReusedToken:
            attempts += 1

    raise TokenFailure('Failed to create token after repeated attempts')
