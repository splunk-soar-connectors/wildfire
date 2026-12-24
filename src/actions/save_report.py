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
import httpx2
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..auth import (
    get_oauth_token_error_message,
    get_request_auth,
    get_verify_ssl,
    is_oauth,
)
from ..utils import WILDFIRE_HTTP_TIMEOUT, add_bytes_to_vault, get_error_detail

SAVE_REPORT_ERRORS = {
    401: "API key invalid",
    404: "The report was not found",
    405: "HTTP method Not Allowed",
    419: "Request report quota exceeded",
    420: "Insufficient arguments",
    421: "Invalid arguments",
    500: "Internal error",
}


def _error_detail(response: httpx2.Response) -> str:
    return get_error_detail(response, SAVE_REPORT_ERRORS)


class SaveReportParams(Params):
    id: str = Param(
        description="File MD5 or Sha256 to get the results of",
        primary=True,
        cef_types=["md5", "sha256", "wildfire task id"],
    )


class SaveReportOutput(ActionOutput):
    name: str
    vault_id: str = OutputField(cef_types=["vault id"])


class SaveReportSummary(ActionOutput):
    name: str = OutputField(column_name="File Name")
    vault_id: str = OutputField(cef_types=["vault id"], column_name="Vault ID")
    file_type: str


def save_report(
    params: SaveReportParams, soar: SOARClient, asset: Asset
) -> SaveReportOutput:
    name = f"{params.id}.pdf"
    verify = get_verify_ssl(asset)
    try:
        response = httpx2.post(
            f"{asset.base_url.rstrip('/')}/publicapi/get/report",
            auth=get_request_auth(asset),
            data={
                **({} if is_oauth(asset) else {"apikey": asset.api_key}),
                "hash": params.id,
                "format": "pdf",
            },
            verify=verify,
            timeout=WILDFIRE_HTTP_TIMEOUT,
            follow_redirects=True,
        )
    except httpx2.HTTPError as exc:
        raise ActionFailure(
            get_oauth_token_error_message(exc) or f"REST Api to server failed: {exc}"
        ) from exc

    try:
        response.raise_for_status()
    except httpx2.HTTPStatusError as exc:
        raise ActionFailure(
            "REST Api Call returned error, "
            f"status_code: {response.status_code}, detail: {_error_detail(response)}"
        ) from exc

    vault_id = add_bytes_to_vault(soar, response.content, name, contains=["pdf"])
    soar.set_message(f"Vault id: {vault_id}, Name: {name}, File type: pdf")
    soar.set_summary(SaveReportSummary(name=name, vault_id=vault_id, file_type="pdf"))
    return SaveReportOutput(name=name, vault_id=vault_id)
