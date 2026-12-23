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
from soar_sdk.abstract import SOARClient
import httpx2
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

GET_SAMPLE_ERRORS = {
    401: "API key invalid",
    403: "Permission Denied",
    404: "The sample was not found",
    405: "HTTP method Not Allowed",
    419: "Request sample quota exceeded",
    420: "Insufficient arguments",
    421: "Invalid arguments",
    500: "Internal error",
}


def _error_detail(response: httpx2.Response) -> str:
    return get_error_detail(response, GET_SAMPLE_ERRORS)


class GetFileParams(Params):
    hash: str = Param(
        description="Hash of file/sample to download",
        primary=True,
        cef_types=["md5", "sha256", "wildfire task id"],
    )


class GetFileOutput(ActionOutput):
    name: str
    vault_id: str = OutputField(cef_types=["vault id"])


class GetFileSummary(ActionOutput):
    name: str = OutputField(column_name="File Name")
    hash: str = OutputField(column_name="Hash")
    file_type: str = OutputField(column_name="File Type")
    vault_id: str = OutputField(cef_types=["vault id"], column_name="Vault ID")


def _classify_sample(content: bytes) -> tuple[str, str]:
    signatures = (
        ((b"MZ",), ".exe", "pe file"),
        ((b"%PDF-",), ".pdf", "pdf"),
        ((b"MDMP",), ".dmp", "process dump"),
        ((b"FWS", b"CWS", b"ZWS"), ".flv", "flash"),
        (
            (
                b"\xd4\xc3\xb2\xa1",
                b"\xa1\xb2\xc3\xd4",
                b"\x4d\x3c\xb2\xa1",
                b"\xa1\xb2\x3c\x4d",
            ),
            ".pcap",
            "pcap",
        ),
    )
    for prefixes, extension, file_type in signatures:
        if content.startswith(prefixes):
            return extension, file_type
    return "", ""


def get_sample(params: GetFileParams, soar: SOARClient, asset: Asset) -> GetFileOutput:
    verify = get_verify_ssl(asset)
    try:
        response = httpx2.post(
            f"{asset.base_url.rstrip('/')}/publicapi/get/sample",
            auth=get_request_auth(asset),
            data={
                **({} if is_oauth(asset) else {"apikey": asset.api_key}),
                "hash": params.hash,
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

    extension, file_type = _classify_sample(response.content)
    name = f"{params.hash}{extension}"
    vault_id = add_bytes_to_vault(
        soar,
        response.content,
        name,
        contains=[file_type] if file_type else [],
    )

    soar.set_message(f"Vault id: {vault_id}, Name: {name}, File type: {file_type}")
    soar.set_summary(
        GetFileSummary(
            name=name,
            hash=params.hash,
            file_type=file_type,
            vault_id=vault_id,
        )
    )
    return GetFileOutput(name=name, vault_id=vault_id)
