from django.conf import settings

from .tokens import InvalidToken, principal_from_token


class TokenBackend:
    """A Django auth backend for a signed token. There is no user row to load."""

    def authenticate(self, request, token=None):
        if token is None:
            return None
        try:
            return principal_from_token(token, settings.CA_AUTH_PUBLIC_KEY)
        except InvalidToken:
            return None

    def get_user(self, user_id):
        return None
