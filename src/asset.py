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
from pydantic import PositiveInt, PrivateAttr, field_validator
from soar_sdk.asset import AssetField, BaseAsset

from .auth import API_KEY_AUTH, OAUTH_AUTH, WildFireOAuthAuth
from .validators import validate_base_url


class Asset(BaseAsset):
    base_url: str = AssetField(
        description="Base URL to WildFire service",
        default="https://wildfire.paloaltonetworks.com",
    )
    verify_server_cert: bool | None = AssetField(
        description="Verify server certificate", default=True
    )
    auth_method: str = AssetField(
        description="Authentication method",
        default=API_KEY_AUTH,
        value_list=[API_KEY_AUTH, OAUTH_AUTH],
    )
    api_key: str | None = AssetField(
        description="API Key (required for 'API Key (legacy)' authentication)",
        sensitive=True,
    )
    client_id: str | None = AssetField(
        description="Client ID (required for 'OAuth2 (Strata Cloud Manager)' authentication)"
    )
    client_secret: str | None = AssetField(
        description="Client Secret (required for 'OAuth2 (Strata Cloud Manager)' authentication)",
        sensitive=True,
    )
    tsg_id: str | None = AssetField(
        description="TSG ID (Tenant Service Group ID, required for 'OAuth2 (Strata Cloud Manager)' authentication)"
    )
    timeout: PositiveInt = AssetField(
        description="Detonate timeout in mins", default=10
    )

    _oauth_auth: WildFireOAuthAuth | None = PrivateAttr(default=None)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        return validate_base_url(value)
