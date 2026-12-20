"""The password hash for Kerbside's local administrator account.

The encoded form is scrypt:<log2 n>:<r>:<p>:<salt>:<hash>, the salt and
hash unpadded URL-safe base64. Colons rather than the conventional dollar
signs, because the hash is set through an environment variable as often
as through kerbside.ini, and docker compose and shells expand a dollar
sign.
"""

import base64
import hashlib
import hmac
import os


SCHEME = 'scrypt'
LOG2_N = 15
R = 8
P = 1
SALT_BYTES = 16
HASH_BYTES = 32

# Refuse parameters that would make one login attempt cost more than this
# much memory: scrypt needs 128 * n * r bytes.
MAX_MEMORY = 256 * 1024 * 1024


def _b64encode(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _b64decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _scrypt(password, salt, log2_n, r, p, length):
    return hashlib.scrypt(
        password.encode('utf-8'), salt=salt, n=2 ** log2_n, r=r, p=p,
        maxmem=MAX_MEMORY + 1024 * 1024, dklen=length)


def hash_password(password):
    """Return the encoded hash of password, with a fresh salt."""
    salt = os.urandom(SALT_BYTES)
    digest = _scrypt(password, salt, LOG2_N, R, P, HASH_BYTES)
    return ':'.join([SCHEME, str(LOG2_N), str(R), str(P),
                     _b64encode(salt), _b64encode(digest)])


def parse(encoded):
    """Split an encoded hash into its parts, or raise ValueError.

    Raises rather than returning None so that a malformed setting is
    refused at startup with a reason, not discovered as a login which
    can never succeed.
    """
    parts = encoded.strip().split(':')
    if len(parts) != 6 or parts[0] != SCHEME:
        raise ValueError(
            'must be the output of "kerbside auth hash-password", which '
            'starts "scrypt:"')
    try:
        log2_n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = _b64decode(parts[4])
        digest = _b64decode(parts[5])
    except ValueError:
        raise ValueError('has a cost parameter, salt or hash which does not parse') from None
    if not (1 <= log2_n <= 30 and 1 <= r <= 64 and 1 <= p <= 16):
        raise ValueError('has an out of range scrypt cost parameter')
    if 128 * (2 ** log2_n) * r > MAX_MEMORY:
        raise ValueError(
            'has scrypt cost parameters needing more than %d MiB per login'
            % (MAX_MEMORY // (1024 * 1024)))
    if len(salt) < 8 or len(digest) < 16:
        raise ValueError('has a salt or hash too short to be one of ours')
    return log2_n, r, p, salt, digest


def verify_password(password, encoded):
    """Whether password matches the encoded hash, in constant time."""
    log2_n, r, p, salt, digest = parse(encoded)
    candidate = _scrypt(password, salt, log2_n, r, p, len(digest))
    return hmac.compare_digest(candidate, digest)
