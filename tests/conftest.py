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
import os
from collections.abc import Callable
from typing import Any, NotRequired, TypedDict

import pytest
from dotenv import find_dotenv, load_dotenv
from soar_sdk.app import App
from soar_sdk.shims.phantom.encryption_helper import encryption_helper

from src.app import create_wildfire_connector_app
from src.asset import API_KEY_AUTH, OAUTH_AUTH


class WildFireAssetConfig(TypedDict):
    base_url: str
    auth_method: str
    api_key: NotRequired[str]
    client_id: NotRequired[str]
    client_secret: NotRequired[str]
    tsg_id: NotRequired[str]
    verify_server_cert: bool


WildFireActionInputFactory = Callable[[str, str, list[dict[str, Any]]], dict[str, Any]]


@pytest.fixture(scope="session")
def wildfire_asset_config() -> WildFireAssetConfig:
    """Load the real WildFire asset configuration without logging credentials."""
    env_path = find_dotenv(usecwd=True)
    if env_path:
        load_dotenv(env_path, override=False)
    auth_method = os.getenv("WILDFIRE_AUTH_METHOD", API_KEY_AUTH)
    if auth_method not in {API_KEY_AUTH, OAUTH_AUTH}:
        pytest.fail("WILDFIRE_AUTH_METHOD must match a supported authentication method")
    credential_fields = (
        ("client_id", "client_secret", "tsg_id")
        if auth_method == OAUTH_AUTH
        else ("api_key",)
    )
    missing = [
        name
        for name in (
            "WILDFIRE_BASE_URL",
            *(f"WILDFIRE_{field.upper()}" for field in credential_fields),
        )
        if not os.getenv(name)
    ]
    if missing:
        pytest.skip(
            "Missing required WildFire live-test environment variables: "
            + ", ".join(missing)
        )

    verify_value = os.getenv("WILDFIRE_VERIFY_SERVER_CERT", "true").strip().lower()
    if verify_value not in {"true", "false"}:
        pytest.fail("WILDFIRE_VERIFY_SERVER_CERT must be 'true' or 'false'")

    config: WildFireAssetConfig = {
        "base_url": os.environ["WILDFIRE_BASE_URL"],
        "auth_method": auth_method,
        "verify_server_cert": verify_value == "true",
    }
    for field in credential_fields:
        config[field] = os.environ[f"WILDFIRE_{field.upper()}"]
    return config


@pytest.fixture
def wildfire_app() -> App:
    """Create an isolated connector app for one test."""
    return create_wildfire_connector_app()


@pytest.fixture
def wildfire_action_input(
    wildfire_asset_config: WildFireAssetConfig,
) -> WildFireActionInputFactory:
    """Build a connector action payload from the real WildFire asset config."""
    asset_id = "wildfire-live-test"

    def create(
        identifier: str, action: str, parameters: list[dict[str, Any]]
    ) -> dict[str, Any]:
        config = {
            "app_version": "4.1.0",
            "directory": ".",
            "main_module": "src.app:app",
            "base_url": wildfire_asset_config["base_url"],
            "verify_server_cert": wildfire_asset_config["verify_server_cert"],
            "auth_method": wildfire_asset_config["auth_method"],
        }
        for field in ("api_key", "client_id", "client_secret", "tsg_id"):
            if field in wildfire_asset_config:
                value = wildfire_asset_config[field]
                config[field] = (
                    encryption_helper.encrypt(value, salt=asset_id)
                    if field in {"api_key", "client_secret"}
                    else value
                )
        return {
            "identifier": identifier,
            "action": action,
            "asset_id": asset_id,
            "container_id": 456,
            "config": config,
            "parameters": parameters,
        }

    return create
