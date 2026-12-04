"""Mint real signed tokens for the tests."""

from datetime import datetime, timedelta, timezone

import jwt

from ca_auth.tokens import BRAND_EDITOR

from .keys import TRUSTED_PRIVATE_KEY


def make_payload(**overrides):
    payload = {
        "sub": "1",
        "roles": [BRAND_EDITOR],
        "schema_version": 1,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
    }
    payload.update(overrides)
    return payload


def make_token(private_key=TRUSTED_PRIVATE_KEY, algorithm="RS256", **overrides):
    return jwt.encode(make_payload(**overrides), private_key, algorithm=algorithm)
