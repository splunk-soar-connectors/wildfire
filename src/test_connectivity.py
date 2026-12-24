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
from pathlib import Path

import httpx2
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger

from .asset import Asset
from .auth import (
    get_oauth_token_error_message,
    get_request_auth,
    get_verify_ssl,
    is_oauth,
)
from .utils import (
    FILE_UPLOAD_ERRORS,
    WILDFIRE_HTTP_TIMEOUT,
    get_error_detail,
    parse_wildfire_xml,
)

__test__ = False

logger = getLogger()
TEST_PDF_NAME = "wildfire_test_connectivity.pdf"
TEST_PDF_PATH = Path(__file__).parents[1] / "templates" / TEST_PDF_NAME


def _error_detail(response: httpx2.Response) -> str:
    return get_error_detail(response, FILE_UPLOAD_ERRORS)


def run_test_connectivity(asset: Asset) -> None:
    """Upload the bundled test PDF to verify WildFire connectivity."""
    if not TEST_PDF_PATH.is_file():
        raise ActionFailure(f'Test pdf file not found at "{TEST_PDF_PATH}"')

    logger.progress("Detonating test pdf file for checking connectivity")
    verify = get_verify_ssl(asset)
    base_url = f"{asset.base_url.rstrip('/')}/publicapi/"
    try:
        with (
            TEST_PDF_PATH.open("rb") as payload,
            httpx2.Client(
                auth=get_request_auth(asset),
                base_url=base_url,
                verify=verify,
                timeout=WILDFIRE_HTTP_TIMEOUT,
                follow_redirects=True,
            ) as client,
        ):
            response = client.post(
                "submit/file",
                data={} if is_oauth(asset) else {"apikey": asset.api_key},
                files={"file": (TEST_PDF_NAME, payload)},
                extensions={"wildfire_uploads": (payload,)},
            )
    except httpx2.HTTPError as exc:
        raise ActionFailure(
            get_oauth_token_error_message(exc) or f"REST Api to server failed: {exc}"
        ) from exc
    except OSError as exc:
        raise ActionFailure(
            f'Unable to open test pdf file at "{TEST_PDF_PATH}": {exc}'
        ) from exc

    try:
        response.raise_for_status()
    except httpx2.HTTPStatusError as exc:
        detail = _error_detail(response)
        raise ActionFailure(
            "REST Api Call returned error, "
            f"status_code: {response.status_code}, detail: {detail}"
        ) from exc

    parse_wildfire_xml(response)
    logger.progress("Test Connectivity Passed")
