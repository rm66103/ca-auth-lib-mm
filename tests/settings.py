"""The minimal Django settings the adapter tests need. Neither service is present."""

from .keys import TRUSTED_PUBLIC_KEY

SECRET_KEY = "ca-auth-tests"

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "rest_framework",
]

DATABASES = {}

USE_TZ = True

CA_AUTH_PUBLIC_KEY = TRUSTED_PUBLIC_KEY
