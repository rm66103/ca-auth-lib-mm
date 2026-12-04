from django.conf import settings
from rest_framework import authentication, exceptions, permissions

from .tokens import BRAND_EDITOR, InvalidToken, Principal, has_role, principal_from_token


class TokenAuthentication(authentication.BaseAuthentication):
    """Reads `Authorization: Bearer <token>`. No header means anonymous."""

    keyword = "Bearer"

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).split()
        if not header or header[0].lower() != self.keyword.lower().encode():
            return None
        if len(header) != 2:
            raise exceptions.AuthenticationFailed("Malformed Authorization header.")

        try:
            principal = principal_from_token(header[1].decode(), settings.CA_AUTH_PUBLIC_KEY)
        except (InvalidToken, UnicodeDecodeError) as error:
            raise exceptions.AuthenticationFailed("Invalid token.") from error
        return principal, header[1].decode()

    def authenticate_header(self, request):
        # Without this, DRF answers a missing or invalid token with 403 instead of 401.
        return self.keyword


class IsBrandEditor(permissions.BasePermission):
    def has_permission(self, request, view):
        user = request.user
        return isinstance(user, Principal) and has_role(user, BRAND_EDITOR)
