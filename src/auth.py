# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import time
from collections.abc import Generator
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx2
from soar_sdk.auth import BasicAuth, OAuthToken
from soar_sdk.exceptions import ActionFailure

from .validators import validate_base_url, validate_timeout

if TYPE_CHECKING:
    from .asset import Asset

API_KEY_AUTH = "API Key (legacy)"  # pragma: allowlist secret
OAUTH_AUTH = "OAuth2 (Strata Cloud Manager)"

SCM_AUTH_URL = "https://auth.apps.paloaltonetworks.com/am/oauth2/access_token"
TOKEN_TIMEOUT = httpx2.Timeout(30.0, connect=10.0)
NONREPLAYABLE_UPLOAD = (
    "Authentication expired (401) during a file upload and the file stream is not "
    "seekable, so the request cannot be safely resent. Please re-run the action."
)


class WildFireOAuthAuth(httpx2.Auth):
    """SCM client credentials with Basic token auth and one 401 retry.

    The SDK's generic client-credentials helper sends credentials in the form,
    and its bearer helper retries only with a refresh token. WildFire instead
    requires Basic authentication and repeats the client-credentials exchange.
    Tokens stay in memory for this asset instance, as in the legacy connector.
    """

    requires_response_body = True

    def __init__(self, client_id: str, client_secret: str, tsg_id: str) -> None:
        self._basic_auth = BasicAuth(client_id, client_secret)
        self._scope = f"tsg_id:{tsg_id}"
        self._token: OAuthToken | None = None
        self._requested_at = 0.0

    def _token_request(self) -> httpx2.Request:
        self._requested_at = time.time()
        request = httpx2.Request(
            "POST",
            SCM_AUTH_URL,
            data={"grant_type": "client_credentials", "scope": self._scope},
            extensions={"timeout": TOKEN_TIMEOUT.as_dict()},
        )
        return next(self._basic_auth.auth_flow(request))

    def _accept_token(self, response: httpx2.Response) -> None:
        if response.status_code != httpx2.codes.OK:
            raise ActionFailure(
                "Failed to obtain OAuth2 access token from Strata Cloud Manager. "
                f"Status code: {response.status_code}"
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise ActionFailure(
                "Failed to obtain OAuth2 access token from Strata Cloud Manager"
            ) from exc
        access_token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise ActionFailure(
                "OAuth2 token response did not contain an 'access_token'"
            )
        try:
            expires_in = int(data.get("expires_in", 900))
        except (TypeError, ValueError, OverflowError):
            expires_in = 900
        cache_ttl = min(expires_in, max(30, expires_in - 120))
        self._token = OAuthToken(
            access_token=access_token,
            expires_at=self._requested_at + cache_ttl,
        )

    def auth_flow(
        self, request: httpx2.Request
    ) -> Generator[httpx2.Request, httpx2.Response]:
        if self._token is None or self._token.is_expired(leeway=0):
            self._accept_token((yield self._token_request()))
        request.headers["Authorization"] = f"Bearer {self._token.access_token}"
        response = yield request
        if response.status_code == httpx2.codes.UNAUTHORIZED:
            for stream in request.extensions.get("wildfire_uploads", ()):
                try:
                    if not stream.seekable():
                        raise ActionFailure(NONREPLAYABLE_UPLOAD)
                    stream.seek(0)
                except (OSError, ValueError) as exc:
                    raise ActionFailure(NONREPLAYABLE_UPLOAD) from exc
            self._token = None
            self._accept_token((yield self._token_request()))
            request.headers["Authorization"] = f"Bearer {self._token.access_token}"
            yield request


def validate_authentication(asset: "Asset") -> None:
    if asset.auth_method == OAUTH_AUTH:
        if not (asset.client_id and asset.client_secret and asset.tsg_id):
            raise ActionFailure(
                "'Client ID', 'Client Secret' and 'TSG ID' are all required in the "
                "asset configuration when 'Authentication method' is "
                "'OAuth2 (Strata Cloud Manager)'"
            )
        if urlsplit(asset.base_url).scheme != "https":
            raise ActionFailure("OAuth2 authentication requires an HTTPS base_url")
    elif asset.auth_method == API_KEY_AUTH:
        if not asset.api_key:
            raise ActionFailure(
                "'API Key' is required in the asset configuration when "
                "'Authentication method' is 'API Key (legacy)'"
            )
    else:
        raise ActionFailure("Unsupported authentication method")


def is_oauth(asset: "Asset") -> bool:
    return asset.auth_method == OAUTH_AUTH


def get_request_auth(asset: "Asset") -> httpx2.Auth | None:
    validate_timeout(asset.timeout)
    validate_base_url(asset.base_url)
    validate_authentication(asset)
    if not is_oauth(asset):
        return None
    if asset._oauth_auth is None:
        asset._oauth_auth = WildFireOAuthAuth(
            asset.client_id or "", asset.client_secret or "", asset.tsg_id or ""
        )
    return asset._oauth_auth


def get_verify_ssl(asset: "Asset", requested: bool | None = None) -> bool:
    if is_oauth(asset):
        return True
    return requested if requested is not None else asset.verify_server_cert is not False


def get_oauth_token_error_message(error: Exception) -> str | None:
    """Identify token-endpoint transport failures without exposing request details."""
    if not isinstance(error, httpx2.RequestError):
        return None
    try:
        if str(error.request.url) != SCM_AUTH_URL:
            return None
    except RuntimeError:
        return None
    if isinstance(error, httpx2.TimeoutException):
        return (
            "Timed out connecting to the OAuth2 token endpoint at Strata Cloud Manager "
            f"({type(error).__name__})"
        )
    return (
        "Failed to obtain OAuth2 access token from Strata Cloud Manager "
        f"({type(error).__name__})"
    )
