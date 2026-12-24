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
import pytest
from pydantic import ValidationError
from soar_sdk.exceptions import ActionFailure

from src.asset import Asset
from src.auth import get_request_auth


@pytest.mark.parametrize(
    "base_url",
    [
        "wildfire.example.com",
        "/wildfire",
        "ftp://wildfire.example.com",
        "https://",
        "https://wildfire.example.com:invalid",
        "https://[invalid",
        "https://wild fire.example.com",
        "https://user@wildfire.example.com",
        "https://user:password@wildfire.example.com",  # pragma: allowlist secret
        "https://wildfire.example.com?region=test",
        "https://wildfire.example.com/#report",
    ],
)
def test_request_rejects_invalid_base_url(base_url: str) -> None:
    asset = Asset(base_url=base_url, api_key="redacted")  # pragma: allowlist secret
    with pytest.raises(
        ActionFailure, match=r"base_url must be an absolute HTTP\(S\) URL"
    ):
        get_request_auth(asset)


@pytest.mark.parametrize(
    "base_url",
    [
        "http://wildfire.example.com",
        "https://wildfire.example.com",
        "https://wildfire.example.com:8443/service/",
    ],
)
def test_asset_accepts_absolute_http_base_url_without_modification(
    base_url: str,
) -> None:
    asset = Asset(base_url=base_url, api_key="redacted")  # pragma: allowlist secret

    assert get_request_auth(asset) is None
    assert asset.base_url == base_url


@pytest.mark.parametrize("timeout", [-7, 0])
def test_request_rejects_non_positive_timeout(timeout: int) -> None:
    asset = Asset(
        base_url="https://example.invalid",
        api_key="redacted",  # pragma: allowlist secret
        timeout=timeout,
    )
    with pytest.raises(ActionFailure, match="timeout must be a positive integer"):
        get_request_auth(asset)


def test_asset_rejects_fractional_timeout() -> None:
    with pytest.raises(ValidationError):
        Asset(
            base_url="https://example.invalid",
            api_key="redacted",  # pragma: allowlist secret
            timeout=1.5,
        )


@pytest.mark.parametrize("timeout", [2, 2.0, "2"])
def test_asset_accepts_positive_integer_timeout(timeout: object) -> None:
    asset = Asset(
        base_url="https://example.invalid",
        api_key="redacted",  # pragma: allowlist secret
        timeout=timeout,
    )

    assert get_request_auth(asset) is None
    assert asset.timeout == 2
    assert isinstance(asset.timeout, int)
