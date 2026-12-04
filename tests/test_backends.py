from django.test import SimpleTestCase

from ca_auth.backends import TokenBackend
from ca_auth.tokens import BRAND_EDITOR, Principal

from .keys import STRANGER_PRIVATE_KEY
from .tokens import make_token


class TokenBackendTests(SimpleTestCase):
    def test_backend_returns_principal_for_valid_token(self):
        principal = TokenBackend().authenticate(None, token=make_token(sub="1"))

        self.assertEqual(principal, Principal(id=1, roles=frozenset([BRAND_EDITOR])))

    def test_backend_returns_none_for_invalid_token(self):
        token = make_token(private_key=STRANGER_PRIVATE_KEY)

        self.assertIsNone(TokenBackend().authenticate(None, token=token))
