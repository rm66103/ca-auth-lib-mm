"""Verify access tokens, read their claims, and check roles.

This module imports neither Django nor DRF.
"""

from dataclasses import dataclass

import jwt

BRAND_EDITOR = "brand-editor"
REVIEW_WRITER = "review-writer"

ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["exp", "sub", "roles", "schema_version"]


class InvalidToken(Exception):
    pass


@dataclass(frozen=True)
class Claims:
    user_id: int
    roles: frozenset[str]
    schema_version: int


@dataclass(frozen=True)
class Principal:
    """The caller of one request, built from its token. Never saved."""

    id: int
    roles: frozenset[str]

    is_authenticated = True
    is_anonymous = False
    is_active = True

    @property
    def pk(self):
        return self.id


def verify_token(token, public_key):
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=[ALGORITHM],
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.PyJWTError as error:
        raise InvalidToken(str(error)) from error


def read_claims(payload):
    schema_version = payload.get("schema_version")
    if schema_version == 1:
        return _read_claims_v1(payload)
    raise InvalidToken(f"Unsupported schema_version: {schema_version!r}")


def _read_claims_v1(payload):
    # JWT requires `sub` to be a string. It carries the WordPress user id.
    try:
        user_id = int(payload["sub"])
    except ValueError as error:
        raise InvalidToken("sub is not a user id") from error

    roles = payload["roles"]
    if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
        raise InvalidToken("roles is not a list of role names")

    return Claims(user_id=user_id, roles=frozenset(roles), schema_version=1)


def has_role(subject, role):
    """`subject` is a Claims or a Principal."""
    return role in subject.roles


def principal_from_token(token, public_key):
    claims = read_claims(verify_token(token, public_key))
    return Principal(id=claims.user_id, roles=claims.roles)
