# ca-auth

Token verification and role checks shared by the ConsumerAffairs Django services. The auth service signs access tokens with its private key. Every other service verifies them locally with the public key and never calls the auth service on a request.

## What is in it

| Module | What it does | Who calls it |
| --- | --- | --- |
| `ca_auth.tokens` | Verifies an RS256 token, reads its claims, checks a role, and builds the request's principal. Imports neither Django nor DRF. | Both adapters below. Any future consumer that verifies tokens. |
| `ca_auth.drf` | `TokenAuthentication` reads `Authorization: Bearer <token>`. `IsBrandEditor` allows only `brand-editor`. | The main app's brand edit endpoint. |
| `ca_auth.backends` | `TokenBackend`, a Django auth backend that returns a principal for a valid token. | Django views outside DRF. |

Minting tokens is not here. Only the auth service mints, and it is the only service that holds the private key.

### The token

| Claim | Value |
| --- | --- |
| `sub` | The WordPress user id, as a string (`"1"`). JWT requires `sub` to be a string. `read_claims` returns it as an integer. |
| `exp` | Expiry. Access tokens last five to fifteen minutes. |
| `roles` | A list of role names: `brand-editor`, `review-writer`. |
| `schema_version` | `1`. See [Releasing a breaking token change](#releasing-a-breaking-token-change). |

Only `RS256` is accepted. A token signed with another key, an unsigned (`alg: none`) token, and an HS256 token are all rejected.

### `request.user`

A valid token becomes a `Principal`: `id` is the user id, and `roles` is the set of role names. It is built in memory for one request and never saved. There is no user table behind it.

## Install

Each service pins its own tag in its requirements file:

```text
ca-auth @ git+https://github.com/rm66103/ca-auth-lib-mm.git@v0.1.0
```

The services can sit on different tags. To move a service to a new version, change that service's line and rebuild that service only.

While the repo is private, a Docker build needs a GitHub token with read access to it. Each service's build receives it as a BuildKit secret, so the token is not stored in the image.

## Use

Set the public key PEM in each consuming service's settings:

```python
CA_AUTH_PUBLIC_KEY = os.environ["CA_AUTH_PUBLIC_KEY"]
```

Protect a DRF view:

```python
from ca_auth.drf import IsBrandEditor, TokenAuthentication


class BrandDetail(generics.RetrieveUpdateAPIView):
    authentication_classes = [TokenAuthentication]

    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return [IsBrandEditor()]
```

Responses:

- No token on a protected method is `401`, with `WWW-Authenticate: Bearer`.
- An invalid or expired token is `401`, on any method, including GET.
- A valid token without `brand-editor` is `403`.
- No token on a public GET succeeds.

## Tests

The tests run with neither Django service present. They boot the minimal settings module in `tests/settings.py`, generate RSA keys at run time, and sign real tokens. The decode call is never mocked.

```bash
pyenv virtualenv 3.15.2 ca-auth-lib
PYENV_VERSION=ca-auth-lib python -m pip install -e .
DJANGO_SETTINGS_MODULE=tests.settings PYENV_VERSION=ca-auth-lib python -m django test tests
```

`test_token_signed_by_another_key_is_rejected` fails if signature verification is turned off in `verify_token`.

## Releasing a breaking token change

The auth service and the consumers deploy separately, so a breaking change to the token cannot land in both at once. It ships as a short compatibility window:

1. **Verifier first.** Release a library tag where `read_claims` accepts both `schema_version` `1` and `2`. Deploy every consumer on that tag. They still receive only v1 tokens.
2. **Issuer second.** Switch the auth service to mint `schema_version: 2`. Consumers already understand it.
3. **Close the window.** Once every v1 token has expired (one access-token lifetime), release a tag that deletes the v1 arm, and move each service to it.

Shipping the issuer first would make every consumer reject the new tokens until it caught up. The second arm is temporary. It is removed in step 3 and does not become a standing feature.
