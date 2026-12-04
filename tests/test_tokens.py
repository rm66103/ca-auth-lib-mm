import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from unittest import TestCase

import jwt

from ca_auth.tokens import (
    BRAND_EDITOR,
    REVIEW_WRITER,
    InvalidToken,
    has_role,
    read_claims,
    verify_token,
)

from .keys import STRANGER_PRIVATE_KEY, TRUSTED_PRIVATE_KEY, TRUSTED_PUBLIC_KEY
from .tokens import make_payload, make_token


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class VerifyTokenTests(TestCase):
    def test_token_signed_by_another_key_is_rejected(self):
        token = make_token(private_key=STRANGER_PRIVATE_KEY)

        with self.assertRaises(InvalidToken):
            verify_token(token, TRUSTED_PUBLIC_KEY)

    def test_token_with_tampered_payload_is_rejected(self):
        header, _, signature = make_token(roles=[REVIEW_WRITER]).split(".")
        forged_payload = make_payload(roles=[BRAND_EDITOR])
        forged_payload["exp"] = int(forged_payload["exp"].timestamp())
        payload = _b64(json.dumps(forged_payload).encode())

        with self.assertRaises(InvalidToken):
            verify_token(f"{header}.{payload}.{signature}", TRUSTED_PUBLIC_KEY)

    def test_unsigned_token_with_alg_none_is_rejected(self):
        token = jwt.encode(make_payload(), None, algorithm="none")

        with self.assertRaises(InvalidToken):
            verify_token(token, TRUSTED_PUBLIC_KEY)

    def test_hs256_token_signed_with_the_public_key_is_rejected(self):
        payload = make_payload()
        payload["exp"] = int(payload["exp"].timestamp())
        signing_input = (
            _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
            + "."
            + _b64(json.dumps(payload).encode())
        )
        signature = hmac.new(
            TRUSTED_PUBLIC_KEY.encode(), signing_input.encode(), hashlib.sha256
        ).digest()

        with self.assertRaises(InvalidToken):
            verify_token(f"{signing_input}.{_b64(signature)}", TRUSTED_PUBLIC_KEY)

    def test_expired_token_is_rejected(self):
        token = make_token(exp=datetime.now(timezone.utc) - timedelta(seconds=1))

        with self.assertRaises(InvalidToken):
            verify_token(token, TRUSTED_PUBLIC_KEY)

    def test_token_missing_roles_claim_is_rejected(self):
        payload = make_payload()
        del payload["roles"]
        token = jwt.encode(payload, TRUSTED_PRIVATE_KEY, algorithm="RS256")

        with self.assertRaises(InvalidToken):
            verify_token(token, TRUSTED_PUBLIC_KEY)


class ReadClaimsTests(TestCase):
    def test_unknown_schema_version_is_rejected(self):
        payload = verify_token(make_token(schema_version=2), TRUSTED_PUBLIC_KEY)

        with self.assertRaises(InvalidToken):
            read_claims(payload)

    def test_valid_token_reads_user_id_as_integer_and_roles(self):
        payload = verify_token(make_token(sub="7", roles=[REVIEW_WRITER]), TRUSTED_PUBLIC_KEY)

        claims = read_claims(payload)

        self.assertEqual(claims.user_id, 7)
        self.assertEqual(claims.roles, frozenset([REVIEW_WRITER]))
        self.assertEqual(claims.schema_version, 1)

    def test_review_writer_does_not_have_brand_editor_role(self):
        payload = verify_token(make_token(roles=[REVIEW_WRITER]), TRUSTED_PUBLIC_KEY)

        claims = read_claims(payload)

        self.assertFalse(has_role(claims, BRAND_EDITOR))
        self.assertTrue(has_role(claims, REVIEW_WRITER))
