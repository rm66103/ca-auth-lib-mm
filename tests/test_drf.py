from django.db import models
from django.test import SimpleTestCase
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory
from rest_framework.views import APIView

from ca_auth.drf import IsBrandEditor, TokenAuthentication
from ca_auth.tokens import REVIEW_WRITER, Principal

from .keys import STRANGER_PRIVATE_KEY
from .tokens import make_token


class PublicView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"ok": True})


class ProtectedView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsBrandEditor]

    def patch(self, request):
        return Response({"ok": True})


def bearer(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


class TokenAuthenticationTests(SimpleTestCase):
    def setUp(self):
        self.factory = APIRequestFactory()

    def test_get_without_token_succeeds(self):
        response = PublicView.as_view()(self.factory.get("/"))

        self.assertEqual(response.status_code, 200)

    def test_get_with_invalid_token_returns_401(self):
        token = make_token(private_key=STRANGER_PRIVATE_KEY)

        response = PublicView.as_view()(self.factory.get("/", **bearer(token)))

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response["WWW-Authenticate"], "Bearer")

    def test_protected_view_without_token_returns_401(self):
        response = ProtectedView.as_view()(self.factory.patch("/"))

        self.assertEqual(response.status_code, 401)

    def test_protected_view_with_review_writer_token_returns_403(self):
        token = make_token(roles=[REVIEW_WRITER])

        response = ProtectedView.as_view()(self.factory.patch("/", **bearer(token)))

        self.assertEqual(response.status_code, 403)

    def test_protected_view_with_brand_editor_token_returns_200(self):
        response = ProtectedView.as_view()(self.factory.patch("/", **bearer(make_token())))

        self.assertEqual(response.status_code, 200)

    def test_request_user_is_principal_not_saved_user(self):
        request = Request(self.factory.get("/", **bearer(make_token(sub="4"))))

        user, _ = TokenAuthentication().authenticate(request)

        self.assertIsInstance(user, Principal)
        self.assertNotIsInstance(user, models.Model)
        self.assertEqual(user.id, 4)
