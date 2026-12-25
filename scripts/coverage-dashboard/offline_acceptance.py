"""What the readers of saved quick checks share.

Saved Gradle reports are bound to the bytes of gradle_identities.py, which imports these names from here.
"""
import hashlib

from application_measurements import GRADLE_IDENTITY_SCHEMA  # noqa: F401

DEADLINE = 50


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_bound(path, expected):
    data = path.read_bytes()
    if sha(data) != expected:
        raise ValueError(f"Digest mismatch for {path.name}")
    return data
