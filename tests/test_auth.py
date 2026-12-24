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
import base64
import json
import os
import time
from urllib.parse import parse_qs

import httpx2
import pytest
from soar_sdk.auth import OAuthToken
from soar_sdk.exceptions import ActionFailure
from soar_sdk.shims.phantom.encryption_helper import encryption_helper

from src.app import create_wildfire_connector_app
from src.asset import API_KEY_AUTH, OAUTH_AUTH, Asset
from src.auth import (
    NONREPLAYABLE_UPLOAD,
    SCM_AUTH_URL,
    WildFireOAuthAuth,
    get_oauth_token_error_message,
    get_request_auth,
    get_verify_ssl,
)


@pytest.fixture
def oauth_asset() -> Asset:
    return Asset(
        auth_method=OAUTH_AUTH,
        client_id="test-client",
        client_secret="test-secret",  # pragma: allowlist secret
        tsg_id="123",
        verify_server_cert=False,
    )


def test_oauth_uses_basic_token_authentication_and_tenant_scope(oauth_asset) -> None:
    auth = get_request_auth(oauth_asset)
    request = httpx2.Request("POST", "https://example.invalid/publicapi/get/report")
    flow = auth.auth_flow(request)

    exchange = next(flow)
    assert str(exchange.url) == SCM_AUTH_URL
    assert exchange.method == "POST"
    assert (
        base64.b64decode(exchange.headers["Authorization"].split()[1])
        == b"test-client:test-secret"
    )
    assert parse_qs(exchange.content.decode()) == {
        "grant_type": ["client_credentials"],
        "scope": ["tsg_id:123"],
    }
    assert exchange.extensions["timeout"]["connect"] == 10.0
    assert exchange.extensions["timeout"]["read"] == 30.0
    authenticated = flow.send(
        httpx2.Response(200, json={"access_token": "first", "expires_in": 900})
    )
    assert authenticated is request
    assert authenticated.headers["Authorization"] == "Bearer first"
    assert isinstance(auth._token, OAuthToken)
    flow.close()


def test_token_cache_is_reused_and_expired_tokens_are_reacquired(oauth_asset) -> None:
    auth = get_request_auth(oauth_asset)
    request = httpx2.Request("POST", "https://example.invalid/publicapi/get/report")
    flow = auth.auth_flow(request)
    next(flow)
    flow.send(httpx2.Response(200, json={"access_token": "first", "expires_in": 900}))
    flow.close()

    assert get_request_auth(oauth_asset) is auth
    cached = auth.auth_flow(request)
    assert next(cached) is request
    cached.close()

    auth._token.expires_at = time.time() - 1
    expired = auth.auth_flow(request)
    assert str(next(expired).url) == SCM_AUTH_URL
    expired.close()


@pytest.mark.parametrize(
    "expires_in, cached_seconds",
    [(900, 780), (60, 30), (10, 10), (0, 0), (None, 780), ("invalid", 780)],
)
def test_token_cache_matches_legacy_refresh_window(expires_in, cached_seconds) -> None:
    auth = WildFireOAuthAuth("client", "secret", "123")  # pragma: allowlist secret
    auth._token_request()
    auth._accept_token(
        httpx2.Response(200, json={"access_token": "test", "expires_in": expires_in})
    )

    assert auth._token.expires_at - auth._requested_at == cached_seconds


def test_oauth_refreshes_once_on_401_without_a_refresh_token(oauth_asset) -> None:
    request = httpx2.Request(
        "POST", "https://example.invalid/publicapi/get/report", data={"hash": "sample"}
    )
    original_body = request.content
    flow = get_request_auth(oauth_asset).auth_flow(request)
    next(flow)
    flow.send(httpx2.Response(200, json={"access_token": "first"}))
    assert str(flow.send(httpx2.Response(401)).url) == SCM_AUTH_URL
    retried = flow.send(httpx2.Response(200, json={"access_token": "second"}))

    assert retried.headers["Authorization"] == "Bearer second"
    assert retried.content == original_body
    with pytest.raises(StopIteration):
        flow.send(httpx2.Response(401))


def test_oauth_rewinds_real_upload_before_retry(oauth_asset, tmp_path) -> None:
    path = tmp_path / "sample.pdf"
    path.write_bytes(b"sample upload bytes")
    with path.open("rb") as stream, httpx2.Client() as client:
        request = client.build_request(
            "POST",
            "https://example.invalid/publicapi/submit/file",
            files={"file": ("sample.pdf", stream)},
            extensions={"wildfire_uploads": (stream,)},
        )
        flow = get_request_auth(oauth_asset).auth_flow(request)
        next(flow)
        flow.send(httpx2.Response(200, json={"access_token": "first"}))
        first_body = b"".join(request.stream)
        assert stream.tell() == path.stat().st_size
        flow.send(httpx2.Response(401))
        assert stream.tell() == 0
        retried = flow.send(httpx2.Response(200, json={"access_token": "second"}))
        assert b"".join(retried.stream) == first_body
        flow.close()


def test_oauth_does_not_retry_nonseekable_upload(oauth_asset) -> None:
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    with os.fdopen(read_fd, "rb") as stream:
        request = httpx2.Request(
            "POST",
            "https://example.invalid/publicapi/submit/file",
            extensions={"wildfire_uploads": (stream,)},
        )
        flow = get_request_auth(oauth_asset).auth_flow(request)
        next(flow)
        flow.send(httpx2.Response(200, json={"access_token": "first"}))
        with pytest.raises(ActionFailure, match="not seekable") as error:
            flow.send(httpx2.Response(401))
        assert str(error.value) == f"Action failure: {NONREPLAYABLE_UPLOAD}"


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(401, text="provider detail"),
        httpx2.Response(200, text="invalid json"),
        httpx2.Response(200, json={}),
        httpx2.Response(200, json=[]),
        httpx2.Response(200, json={"access_token": ""}),
    ],
)
def test_oauth_token_failures_are_action_failures_without_raw_response(
    oauth_asset, response
) -> None:
    flow = get_request_auth(oauth_asset).auth_flow(
        httpx2.Request("POST", "https://example.invalid/publicapi/get/report")
    )
    next(flow)
    with pytest.raises(ActionFailure) as error:
        flow.send(response)
    assert "provider detail" not in str(error.value)
    assert "invalid json" not in str(error.value)


@pytest.mark.parametrize("requested", [None, True, False])
def test_oauth_always_requires_certificate_verification(oauth_asset, requested) -> None:
    assert get_verify_ssl(oauth_asset, requested) is True


def test_api_key_assets_keep_legacy_defaults_and_verification_choice() -> None:
    asset = Asset(
        api_key="redacted",  # pragma: allowlist secret
        verify_server_cert=False,
    )
    assert asset.auth_method == API_KEY_AUTH
    assert get_request_auth(asset) is None
    assert get_verify_ssl(asset) is False
    assert get_verify_ssl(asset, True) is True


@pytest.mark.parametrize("missing", ["client_id", "client_secret", "tsg_id"])
def test_oauth_requires_all_three_credentials(missing) -> None:
    fields = dict(
        auth_method=OAUTH_AUTH,
        client_id="test-client",
        client_secret="test-secret",  # pragma: allowlist secret
        tsg_id="123",
    )
    fields.pop(missing)
    with pytest.raises(ActionFailure, match="are all required"):
        get_request_auth(Asset(**fields))


def test_api_key_mode_requires_key_and_rejects_unknown_authentication() -> None:
    with pytest.raises(ActionFailure, match="'API Key' is required"):
        get_request_auth(Asset())
    with pytest.raises(ActionFailure, match="Unsupported authentication method"):
        get_request_auth(Asset(auth_method="unsupported"))


@pytest.mark.parametrize(
    ("identifier", "parameters"),
    [
        ("test_connectivity", {}),
        ("detonate_file", {"vault_id": "offline-vault-id"}),
        ("detonate_url", {"url": "https://example.invalid/sample"}),
        ("get_url_reputation", {"url": "https://example.invalid/sample"}),
        ("get_report", {"id": "offline-sample-hash"}),
        ("get_sample", {"hash": "offline-sample-hash"}),
        ("get_pcap", {"hash": "offline-sample-hash", "platform": "Default"}),
        ("save_report", {"id": "offline-sample-hash"}),
        ("make_request", {"endpoint": "get/verdict", "http_method": "post"}),
    ],
)
@pytest.mark.parametrize(
    ("invalid_configuration", "message"),
    [
        ("missing_oauth_credentials", "are all required"),
        ("missing_api_key", "'API Key' is required"),
        ("unsupported_method", "Unsupported authentication method"),
        ("oauth_over_http", "requires an HTTPS base_url"),
        ("invalid_base_url", "base_url must be an absolute HTTP(S) URL"),
        ("negative_timeout", "timeout must be a positive integer"),
        ("zero_timeout", "timeout must be a positive integer"),
    ],
)
def test_invalid_authentication_returns_sdk_action_failure_before_network_or_vault(
    identifier, parameters, invalid_configuration, message
) -> None:
    """Exercise actual SDK dispatch with invalid config, without sending requests."""
    asset_id = "offline-oauth-regression"
    configuration = {
        "app_version": "4.1.0",
        "directory": ".",
        "main_module": "src.app:app",
        "base_url": "https://example.invalid",
        "auth_method": OAUTH_AUTH,
        "client_id": "offline-client",
        "client_secret": encryption_helper.encrypt(
            "offline-placeholder", salt=asset_id
        ),
        "tsg_id": "123",
    }
    if invalid_configuration == "missing_oauth_credentials":
        configuration.pop("tsg_id")
    elif invalid_configuration == "missing_api_key":
        configuration["auth_method"] = API_KEY_AUTH
    elif invalid_configuration == "unsupported_method":
        configuration["auth_method"] = "unsupported"
    elif invalid_configuration == "oauth_over_http":
        configuration["base_url"] = "http://example.invalid"
    elif invalid_configuration == "invalid_base_url":
        configuration["base_url"] = "wildfire.example.com"
    else:
        configuration["timeout"] = (
            -1 if invalid_configuration == "negative_timeout" else 0
        )

    app = create_wildfire_connector_app()
    app.handle(
        json.dumps(
            {
                "identifier": identifier,
                "action": identifier,
                "asset_id": asset_id,
                "config": configuration,
                "parameters": [parameters],
            }
        )
    )
    results = app.actions_manager.get_results()
    assert len(results) == 1
    result = results[0]
    assert result.get_status() is False
    assert message in result.get_message()
    assert "Traceback" not in result.get_message()
    assert "offline-placeholder" not in result.get_message()


def test_api_key_authentication_still_accepts_http() -> None:
    asset = Asset(base_url="http://example.invalid", api_key="offline-placeholder")
    assert get_request_auth(asset) is None


@pytest.mark.parametrize(
    ("error_class", "expected"),
    [
        (httpx2.ConnectTimeout, "Timed out connecting"),
        (httpx2.ReadTimeout, "Timed out connecting"),
        (httpx2.WriteTimeout, "Timed out connecting"),
        (httpx2.PoolTimeout, "Timed out connecting"),
        (httpx2.ConnectError, "Failed to obtain OAuth2 access token"),
        (httpx2.ProxyError, "Failed to obtain OAuth2 access token"),
    ],
)
def test_token_transport_errors_identify_strata_without_exposing_details(
    error_class, expected
) -> None:
    request = httpx2.Request("POST", SCM_AUTH_URL)
    error = error_class("sensitive transport details", request=request)
    message = get_oauth_token_error_message(error)
    assert expected in message
    assert "Strata Cloud Manager" in message
    assert error_class.__name__ in message
    assert "sensitive transport details" not in message


@pytest.mark.parametrize(
    "error",
    [
        httpx2.ReadTimeout("no attached request"),
        httpx2.ReadTimeout(
            "API timeout",
            request=httpx2.Request(
                "POST", "https://example.invalid/publicapi/get/report"
            ),
        ),
        httpx2.ReadTimeout(
            "different endpoint",
            request=httpx2.Request(
                "POST", "https://auth.apps.paloaltonetworks.com/other"
            ),
        ),
        OSError("file read failed"),
    ],
)
def test_non_token_errors_keep_existing_action_error_handling(error) -> None:
    assert get_oauth_token_error_message(error) is None
